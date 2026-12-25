# -*- coding: utf-8 -*-
import logging

import odoo
from odoo import api, models
from odoo.http import request

from .mixins import set_rls_company

_logger = logging.getLogger(__name__)


def _parse_cids_cookie(raw_cids):
    """Parse Odoo's `cids` cookie (e.g. '1-2' or '43') into a list of positive ints."""
    if not raw_cids:
        return []
    out = []
    for part in str(raw_cids).replace(',', '-').split('-'):
        part = part.strip()
        if part.isdigit():
            val = int(part)
            if val > 0:
                out.append(val)
    return out


def _resolve_safe_company_id(env, requested_cids=None):
    """Resolve the active tenant company_id safely within the authenticated user's company scope."""
    if not env or not env.uid:
        return None
    user = env.user.sudo()
    allowed_ids = set(user.company_ids.ids)
    if user.company_id:
        allowed_ids.add(user.company_id.id)

    candidates = []
    if requested_cids:
        candidates.extend(requested_cids)
    ctx_cids = env.context.get('allowed_company_ids')
    if isinstance(ctx_cids, (list, tuple)):
        candidates.extend(ctx_cids)

    for raw in candidates:
        try:
            cid = int(raw)
        except (TypeError, ValueError):
            continue
        if cid > 0 and (env.su or cid in allowed_ids):
            return cid

    if user.company_id:
        return user.company_id.id
    if allowed_ids:
        return min(allowed_ids)
    return None


def _install_call_kw_rls_hook():
    """Idempotently wrap odoo.api.call_kw so JSON-RPC / XML-RPC / web call_kw bind PG RLS GUC."""
    orig_call_kw = getattr(odoo.api, 'call_kw', None)
    if orig_call_kw is None or getattr(orig_call_kw, '_polo_rls_wrapped', False):
        return

    def _polo_rls_call_kw(model, name, args, kwargs):
        try:
            env = model.env
            if env and env.uid:
                ctx_cids = None
                if isinstance(kwargs, dict):
                    kw_ctx = kwargs.get('context')
                    if isinstance(kw_ctx, dict) and kw_ctx.get('allowed_company_ids'):
                        ctx_cids = kw_ctx.get('allowed_company_ids')
                cid = _resolve_safe_company_id(env, requested_cids=ctx_cids)
                if cid:
                    set_rls_company(env, cid)
        except Exception as exc:  # pragma: no cover - defensive guard around RPC entry
            _logger.debug('Polo RLS call_kw GUC bind skipped: %s', exc)
        return orig_call_kw(model, name, args, kwargs)

    _polo_rls_call_kw._polo_rls_wrapped = True
    _polo_rls_call_kw._polo_orig_call_kw = orig_call_kw
    odoo.api.call_kw = _polo_rls_call_kw


_install_call_kw_rls_hook()


class PoloIrHttp(models.AbstractModel):
    _inherit = 'ir.http'

    @classmethod
    def _bind_polo_rls_company(cls):
        """Bind PostgreSQL transaction-local `app.current_company_id` for the current HTTP request."""
        if not request or not getattr(request, 'env', None):
            return
        env = request.env
        if not env.uid:
            return
        cookie_cids = _parse_cids_cookie(request.httprequest.cookies.get('cids'))
        cid = _resolve_safe_company_id(env, requested_cids=cookie_cids)
        if cid:
            set_rls_company(env, cid)

    @classmethod
    def _authenticate(cls, endpoint):
        res = super()._authenticate(endpoint)
        cls._bind_polo_rls_company()
        return res

    @classmethod
    def _pre_dispatch(cls, rule, args):
        cls._bind_polo_rls_company()
        res = super()._pre_dispatch(rule, args)
        cls._bind_polo_rls_company()
        return res
