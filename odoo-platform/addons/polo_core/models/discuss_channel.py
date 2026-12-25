# -*- coding: utf-8 -*-
from odoo import models


class DiscussChannel(models.Model):
    _inherit = 'discuss.channel'

    def _subscribe_users_automatically_get_members(self):
        """Scope auto-subscribed Discuss channel members strictly to the active tenant company.

        Prevents pooled-SaaS cross-tenant channel leakage via global groups (such as
        `base.group_user` on `#general`) and ensures PostgreSQL FORCE RLS under
        non-superuser `polo_app_user` never dereferences another tenant's `res.partner`
        records during user or SCIM 2.0 provisioning.
        """
        active_cid = self.env.company.id if self.env.company else None
        if not active_cid:
            return super()._subscribe_users_automatically_get_members()

        result = {}
        for channel in self:
            tenant_users = channel.group_ids.users.filtered(
                lambda u: u.active and u.company_id.id == active_cid
            )
            tenant_partners = tenant_users.mapped('partner_id').exists().filtered(lambda p: p.active)
            existing_ids = set(channel.channel_partner_ids.ids)
            result[channel.id] = [pid for pid in tenant_partners.ids if pid not in existing_ids]
        return result
