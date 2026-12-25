# -*- coding: utf-8 -*-
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import uuid

from odoo import api, fields, models
from odoo.exceptions import AccessError, ValidationError

from .fields_ext import BigIntField
from .mixins import set_rls_company

# Unforgeable in-process sentinel so direct ORM create() cannot forge audit entries.
_AUDIT_RECORD_TOKEN = object()
GENESIS_PREV_HASH = '0' * 64


def compute_audit_entry_hash(
    company_id,
    chain_seq,
    prev_hash,
    action,
    model_name,
    res_id,
    payload_json,
    entry_uuid,
):
    """Exact SHA-256 hash formula matching PostgreSQL polo_audit_log_chain_fn()."""
    parts = [
        str(int(company_id)),
        str(int(chain_seq)),
        str(prev_hash or GENESIS_PREV_HASH),
        str(action or ''),
        str(model_name or ''),
        str(int(res_id or 0)),
        str(payload_json if payload_json is not None else ''),
        str(entry_uuid or ''),
    ]
    raw = '|'.join(parts).encode('utf-8')
    return hashlib.sha256(raw).hexdigest()


class PoloAuditLog(models.Model):
    _name = 'polo.audit.log'
    _description = 'Polo Immutable Hash-Chained Audit Log (PostgreSQL WORM Trigger Protected)'
    _order = 'occurred_at desc, id desc'

    company_id = fields.Many2one(
        'res.company',
        string='Company',
        required=True,
        default=lambda self: self.env.company,
        index=True,
        readonly=True,
    )
    actor_user_id = fields.Many2one(
        'res.users',
        string='Actor User',
        index=True,
        readonly=True,
        ondelete='restrict',
    )
    actor_ref = fields.Char(
        string='Actor Reference',
        index=True,
        readonly=True,
        help='Holds user:<id>, apikey:<uuid>, or system so non-user actors never fail UUID/FK casts.',
    )
    action = fields.Char(
        string='Action',
        required=True,
        index=True,
        readonly=True,
    )
    model_name = fields.Char(
        string='Target Model',
        required=True,
        index=True,
        readonly=True,
    )
    res_id = fields.Integer(
        string='Target Record ID',
        index=True,
        readonly=True,
    )
    legacy_uuid = fields.Char(
        string='Target Legacy UUID',
        size=36,
        index=True,
        readonly=True,
    )
    entry_uuid = fields.Char(
        string='Audit Entry UUID',
        size=36,
        required=True,
        index=True,
        readonly=True,
        copy=False,
        default=lambda self: str(uuid.uuid4()),
    )
    payload_json = fields.Text(
        string='Payload (JSON)',
        readonly=True,
    )
    ip_address = fields.Char(string='IP Address', readonly=True)
    user_agent = fields.Char(string='User Agent', readonly=True)
    occurred_at = fields.Datetime(
        string='Occurred At (UTC)',
        required=True,
        default=fields.Datetime.now,
        index=True,
        readonly=True,
    )
    chain_seq = BigIntField(
        string='Chain Sequence',
        readonly=True,
        copy=False,
    )
    prev_hash = fields.Char(
        string='Previous Entry SHA-256',
        size=64,
        readonly=True,
        copy=False,
    )
    entry_hash = fields.Char(
        string='Entry SHA-256 Hash',
        size=64,
        readonly=True,
        copy=False,
        index=True,
    )

    def init(self):
        """Install DB-level hash-chain head table, BEFORE INSERT chain trigger (core PG sha256,
        zero pgcrypto needed), ENABLE ALWAYS WORM trigger, and production composite/BRIN indexes."""
        super().init()
        cr = self.env.cr

        # 1. Per-company chain head table (tiny hot table with fillfactor=50 for HOT updates)
        cr.execute(
            """
            CREATE TABLE IF NOT EXISTS polo_audit_chain_head (
                company_id INTEGER PRIMARY KEY,
                last_seq BIGINT NOT NULL DEFAULT 0,
                last_hash CHAR(64) NOT NULL DEFAULT repeat('0', 64)
            ) WITH (fillfactor = 50);
            """
        )

        # 2. Controlled one-time backfill for any pre-upgrade rows with NULL entry_hash
        cr.execute(
            'SELECT EXISTS (SELECT 1 FROM polo_audit_log WHERE entry_hash IS NULL)'
        )
        needs_backfill = cr.fetchone()[0]
        if needs_backfill:
            cr.execute('DROP TRIGGER IF EXISTS polo_audit_log_immutable_trg ON polo_audit_log;')
            cr.execute('DROP TRIGGER IF EXISTS polo_audit_log_chain_trg ON polo_audit_log;')
            cr.execute(
                """
                SELECT DISTINCT company_id
                FROM polo_audit_log
                WHERE entry_hash IS NULL
                ORDER BY company_id
                """
            )
            company_ids = [r[0] for r in cr.fetchall()]
            for cid in company_ids:
                cr.execute('SELECT pg_advisory_xact_lock(70104001, %s)', (cid,))
                cr.execute(
                    """
                    INSERT INTO polo_audit_chain_head (company_id, last_seq, last_hash)
                    VALUES (%s, 0, repeat('0', 64))
                    ON CONFLICT (company_id) DO NOTHING
                    """,
                    (cid,),
                )
                cr.execute(
                    'SELECT last_seq, last_hash FROM polo_audit_chain_head WHERE company_id = %s FOR UPDATE',
                    (cid,),
                )
                last_seq, prev_h = cr.fetchone()
                prev_h = (prev_h or GENESIS_PREV_HASH).strip()
                cr.execute(
                    """
                    SELECT id, action, model_name, res_id, payload_json, entry_uuid
                    FROM polo_audit_log
                    WHERE company_id = %s AND entry_hash IS NULL
                    ORDER BY occurred_at ASC, id ASC
                    """,
                    (cid,),
                )
                for row_id, act, mod, rid, pjson, euuid in cr.fetchall():
                    last_seq += 1
                    entry_h = compute_audit_entry_hash(
                        cid, last_seq, prev_h, act, mod, rid, pjson, euuid
                    )
                    cr.execute(
                        """
                        UPDATE polo_audit_log
                        SET chain_seq = %s, prev_hash = %s, entry_hash = %s
                        WHERE id = %s
                        """,
                        (last_seq, prev_h, entry_h, row_id),
                    )
                    prev_h = entry_h
                cr.execute(
                    """
                    UPDATE polo_audit_chain_head
                    SET last_seq = %s, last_hash = %s
                    WHERE company_id = %s
                    """,
                    (last_seq, prev_h, cid),
                )

        # 3. Core PostgreSQL 11+ sha256 BEFORE INSERT chain trigger (ZERO pgcrypto dependency!)
        # SECURITY DEFINER with pinned search_path lets polo_app_user advance the chain head
        # ONLY via INSERT INTO polo_audit_log while having zero direct write privileges on polo_audit_chain_head.
        cr.execute(
            """
            CREATE OR REPLACE FUNCTION public.polo_audit_log_chain_fn()
            RETURNS TRIGGER
            LANGUAGE plpgsql
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $$
            DECLARE
                prev_h CHAR(64);
                next_seq BIGINT;
            BEGIN
                PERFORM pg_catalog.pg_advisory_xact_lock(70104001, NEW.company_id);

                SELECT last_seq + 1, last_hash
                  INTO next_seq, prev_h
                  FROM public.polo_audit_chain_head
                 WHERE company_id = NEW.company_id
                   FOR UPDATE;

                IF NOT FOUND THEN
                    INSERT INTO public.polo_audit_chain_head (company_id, last_seq, last_hash)
                    VALUES (NEW.company_id, 0, repeat('0', 64))
                    ON CONFLICT (company_id) DO NOTHING;

                    SELECT last_seq + 1, last_hash
                      INTO next_seq, prev_h
                      FROM public.polo_audit_chain_head
                     WHERE company_id = NEW.company_id
                       FOR UPDATE;
                END IF;

                NEW.chain_seq := next_seq;
                NEW.prev_hash := prev_h;
                NEW.entry_hash := encode(
                    sha256(
                        convert_to(
                            concat_ws(
                                '|',
                                NEW.company_id,
                                next_seq,
                                prev_h,
                                COALESCE(NEW.action, ''),
                                COALESCE(NEW.model_name, ''),
                                COALESCE(NEW.res_id, 0),
                                COALESCE(NEW.payload_json, ''),
                                COALESCE(NEW.entry_uuid, '')
                            ),
                            'UTF8'
                        )
                    ),
                    'hex'
                );

                UPDATE public.polo_audit_chain_head
                   SET last_seq = next_seq,
                       last_hash = NEW.entry_hash
                 WHERE company_id = NEW.company_id;

                RETURN NEW;
            END;
            $$;

            DROP TRIGGER IF EXISTS polo_audit_log_chain_trg ON polo_audit_log;
            CREATE TRIGGER polo_audit_log_chain_trg
                BEFORE INSERT ON polo_audit_log
                FOR EACH ROW
                EXECUTE FUNCTION public.polo_audit_log_chain_fn();
            ALTER TABLE polo_audit_log ENABLE ALWAYS TRIGGER polo_audit_log_chain_trg;
            """
        )

        # 4. WORM immutability trigger upgraded to ENABLE ALWAYS (fires even in replica role)
        cr.execute(
            """
            CREATE OR REPLACE FUNCTION polo_audit_log_immutable_fn()
            RETURNS TRIGGER AS $$
            BEGIN
                RAISE EXCEPTION
                    'polo_audit_log is strictly append-only; % is prohibited', TG_OP
                    USING ERRCODE = '42501';
            END;
            $$ LANGUAGE plpgsql;

            DROP TRIGGER IF EXISTS polo_audit_log_immutable_trg ON polo_audit_log;
            CREATE TRIGGER polo_audit_log_immutable_trg
                BEFORE UPDATE OR DELETE OR TRUNCATE ON polo_audit_log
                FOR EACH STATEMENT
                EXECUTE FUNCTION polo_audit_log_immutable_fn();
            ALTER TABLE polo_audit_log ENABLE ALWAYS TRIGGER polo_audit_log_immutable_trg;
            """
        )

        # 5. Production composite, unique chain_seq, and BRIN indexes (100% vanilla PG16)
        cr.execute(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS idx_polo_audit_log_co_chain_seq
                ON polo_audit_log (company_id, chain_seq)
                WHERE chain_seq IS NOT NULL AND chain_seq > 0;
            CREATE INDEX IF NOT EXISTS idx_polo_audit_log_co_occurred_id
                ON polo_audit_log (company_id, occurred_at DESC, id DESC);
            CREATE INDEX IF NOT EXISTS idx_polo_audit_log_occurred_brin
                ON polo_audit_log USING brin (occurred_at);
            """
        )

        # 6. Native PG16 LZ4 TOAST compression on payload_json (guarded for portability)
        try:
            with cr.savepoint():
                cr.execute(
                    'ALTER TABLE polo_audit_log ALTER COLUMN payload_json SET COMPRESSION lz4;'
                )
        except Exception:
            pass

    @api.model_create_multi
    def create(self, vals_list):
        if not self.env.su and self.env.context.get('_polo_audit_token') is not _AUDIT_RECORD_TOKEN:
            raise AccessError(
                'Direct creation of polo.audit.log records is prohibited; use polo.audit.log.record().'
            )
        records = super().create(vals_list)
        records.flush_recordset()
        records.invalidate_recordset(['chain_seq', 'prev_hash', 'entry_hash'])
        return records

    def write(self, vals):
        raise AccessError(
            'polo.audit.log is strictly immutable; UPDATE operations are prohibited.'
        )

    def unlink(self):
        raise AccessError(
            'polo.audit.log is strictly immutable; DELETE operations are prohibited.'
        )

    @api.model
    def record(
        self,
        company_id,
        actor_user_id,
        action,
        model_name,
        res_id=0,
        legacy_uuid=None,
        payload=None,
        actor_ref=None,
        ip_address=None,
        user_agent=None,
    ):
        """Append a single immutable hash-chained audit event safely."""
        comp_id = company_id.id if hasattr(company_id, 'id') else int(company_id)
        if hasattr(actor_user_id, 'id'):
            uid = actor_user_id.id or False
        elif isinstance(actor_user_id, int) and actor_user_id > 0:
            uid = actor_user_id
        else:
            uid = False

        if not actor_ref:
            if self.env.context.get('polo_api_key_id'):
                actor_ref = f"apikey:{self.env.context['polo_api_key_id']}"
            elif uid:
                actor_ref = f'user:{uid}'
            else:
                actor_ref = 'system'

        if isinstance(payload, str):
            serialized_payload = payload
        elif payload is not None:
            serialized_payload = json.dumps(payload, default=str, sort_keys=True)
        else:
            serialized_payload = '{}'

        return self.sudo().with_context(_polo_audit_token=_AUDIT_RECORD_TOKEN).create({
            'company_id': comp_id,
            'actor_user_id': uid,
            'actor_ref': actor_ref,
            'action': action,
            'model_name': model_name,
            'res_id': int(res_id or 0),
            'legacy_uuid': legacy_uuid or False,
            'payload_json': serialized_payload,
            'ip_address': ip_address or False,
            'user_agent': user_agent or False,
            'occurred_at': fields.Datetime.now(),
        })

    @api.model
    def verify_audit_chain(self, company_id=None):
        """Cryptographically verify the entire per-tenant SHA-256 WORM hash chain.

        Returns:
            dict(valid, company_id, checked, head_seq, head_hash, broken_at_seq)
        """
        target_company = (
            self.env['res.company'].sudo().browse(int(company_id)).exists()
            if company_id and not isinstance(company_id, models.BaseModel)
            else (company_id or self.env.company)
        )
        if not target_company:
            return {
                'valid': False,
                'company_id': None,
                'checked': 0,
                'head_seq': 0,
                'head_hash': GENESIS_PREV_HASH,
                'broken_at_seq': 0,
            }
        if (
            not self.env.su
            and target_company not in self.env.user.company_ids
            and target_company != self.env.user.company_id
        ):
            raise AccessError('Cross-tenant audit chain verification is strictly prohibited.')

        cid = target_company.id
        set_rls_company(self.env, cid)

        self.env.cr.execute(
            """
            SELECT chain_seq, prev_hash, entry_hash, action, model_name,
                   res_id, payload_json, entry_uuid
            FROM polo_audit_log
            WHERE company_id = %s
            ORDER BY chain_seq ASC, id ASC
            """,
            (cid,),
        )
        rows = self.env.cr.fetchall()

        expected_prev = GENESIS_PREV_HASH
        expected_seq = 0
        checked = 0
        broken_at_seq = None
        broken_entry_uuid = None

        for chain_seq, prev_hash, entry_hash, act, mod, rid, pjson, euuid in rows:
            expected_seq += 1
            checked += 1
            actual_prev = (prev_hash or '').strip()
            actual_hash = (entry_hash or '').strip()
            recomputed = compute_audit_entry_hash(
                cid, chain_seq or 0, actual_prev, act, mod, rid, pjson, euuid
            )
            if (
                chain_seq != expected_seq
                or actual_prev != expected_prev
                or actual_hash != recomputed
            ):
                broken_at_seq = int(chain_seq or expected_seq)
                broken_entry_uuid = euuid or f'seq #{broken_at_seq}'
                break
            expected_prev = actual_hash

        self.env.cr.execute(
            'SELECT last_seq, last_hash FROM polo_audit_chain_head WHERE company_id = %s',
            (cid,),
        )
        head_row = self.env.cr.fetchone()
        head_seq = int(head_row[0]) if head_row else 0
        head_hash = (head_row[1] or GENESIS_PREV_HASH).strip() if head_row else GENESIS_PREV_HASH

        valid = (
            broken_at_seq is None
            and (checked == 0 or (head_seq == expected_seq and head_hash == expected_prev))
        )
        if broken_at_seq is None and not valid:
            broken_at_seq = expected_seq or head_seq
            broken_entry_uuid = f'seq #{broken_at_seq}'

        return {
            'valid': valid,
            'company_id': cid,
            'checked': checked,
            'checked_count': checked,
            'head_seq': head_seq,
            'head_hash': head_hash,
            'broken_at_seq': broken_at_seq,
            'broken_entry_uuid': broken_entry_uuid,
        }

    @api.model
    def _parse_bundle_timestamp(self, raw_val, label):
        if raw_val is None or raw_val is False or raw_val == '':
            return None
        if isinstance(raw_val, datetime):
            if raw_val.tzinfo is not None:
                return raw_val.astimezone(timezone.utc).replace(tzinfo=None)
            return raw_val
        if isinstance(raw_val, str):
            cleaned = raw_val.strip()
            if not cleaned:
                return None
            if cleaned.endswith('Z'):
                cleaned = cleaned[:-1] + '+00:00'
            try:
                parsed = datetime.fromisoformat(cleaned)
            except ValueError as exc:
                raise ValidationError(f"Invalid ISO-8601 timestamp for '{label}': {raw_val}") from exc
            if parsed.tzinfo is not None:
                return parsed.astimezone(timezone.utc).replace(tzinfo=None)
            return parsed
        raise ValidationError(f"Unsupported timestamp value for '{label}'.")

    @api.model
    def _resolve_bundle_signing_secret(self):
        from ..controllers.internal_api import is_valid_s2s_secret

        secret = (os.environ.get('POLO_S2S_SECRET') or '').strip()
        if not secret:
            secret = (
                self.env['ir.config_parameter']
                .sudo()
                .get_param('polo.s2s_secret', default='')
                or ''
            ).strip()
        if not is_valid_s2s_secret(secret):
            raise ValidationError(
                'Fail-closed audit export error: valid POLO_S2S_SECRET / polo.s2s_secret (>=32 chars) '
                'must be configured to sign audit evidence bundles.'
            )
        return secret

    @api.model
    def export_evidence_bundle(self, company_id=None, since=None, until=None, limit=5000):
        """Export a cryptographically verified, HMAC-SHA256-signed canonical JSONL audit evidence bundle."""
        target_company = (
            self.env['res.company'].sudo().browse(int(company_id)).exists()
            if company_id and not isinstance(company_id, models.BaseModel)
            else (company_id or self.env.company)
        )
        if not target_company:
            raise ValidationError('Target company not found for audit evidence export.')

        if not self.env.su:
            if (
                target_company not in self.env.user.company_ids
                and target_company != self.env.user.company_id
            ):
                raise AccessError('Cross-tenant audit evidence bundle export is strictly prohibited.')
            if not (
                self.env.user.has_group('polo_core.group_polo_manager')
                or self.env.user.has_group('polo_core.group_polo_admin')
            ):
                raise AccessError('Audit evidence export requires Polo Manager or Administrator role.')

        cid = target_company.id
        set_rls_company(self.env, cid)

        since_dt = self._parse_bundle_timestamp(since, 'since')
        until_dt = self._parse_bundle_timestamp(until, 'until')
        if since_dt and until_dt and since_dt > until_dt:
            raise ValidationError("'since' timestamp must be earlier than or equal to 'until'.")

        try:
            limit_int = max(1, min(int(limit or 5000), 50000))
        except (TypeError, ValueError) as exc:
            raise ValidationError('limit must be a positive integer.') from exc

        signing_secret = self._resolve_bundle_signing_secret()
        chain_result = self.verify_audit_chain(company_id=cid)

        self.env.cr.execute(
            """
            SELECT id, company_id, entry_uuid, chain_seq, prev_hash, entry_hash,
                   occurred_at, action, model_name, res_id, legacy_uuid,
                   actor_user_id, actor_ref, ip_address, user_agent, payload_json
              FROM polo_audit_log
             WHERE company_id = %s
               AND (%s::timestamp IS NULL OR occurred_at >= %s::timestamp)
               AND (%s::timestamp IS NULL OR occurred_at <= %s::timestamp)
             ORDER BY chain_seq ASC, id ASC
             LIMIT %s
            """,
            (cid, since_dt, since_dt, until_dt, until_dt, limit_int),
        )
        rows = self.env.cr.fetchall()

        canonical_lines = []
        for (
            row_id,
            row_cid,
            entry_uuid,
            chain_seq,
            prev_hash,
            entry_hash,
            occurred_at,
            action,
            model_name,
            res_id,
            legacy_uuid,
            actor_user_id,
            actor_ref,
            ip_address,
            user_agent,
            payload_json,
        ) in rows:
            entry_obj = {
                'id': int(row_id),
                'company_id': int(row_cid),
                'entry_uuid': entry_uuid or '',
                'chain_seq': int(chain_seq or 0),
                'prev_hash': (prev_hash or '').strip(),
                'entry_hash': (entry_hash or '').strip(),
                'occurred_at': occurred_at.isoformat() if isinstance(occurred_at, datetime) else str(occurred_at or ''),
                'action': action or '',
                'model_name': model_name or '',
                'res_id': int(res_id or 0),
                'legacy_uuid': legacy_uuid or None,
                'actor_user_id': int(actor_user_id) if actor_user_id else None,
                'actor_ref': actor_ref or '',
                'ip_address': ip_address or None,
                'user_agent': user_agent or None,
                'payload_json': payload_json or '{}',
            }
            canonical_lines.append(
                json.dumps(entry_obj, sort_keys=True, separators=(',', ':'), default=str)
            )

        jsonl_text = '\n'.join(canonical_lines)
        jsonl_sha256 = hashlib.sha256(jsonl_text.encode('utf-8')).hexdigest()
        exported_at = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
        head_seq = int(chain_result['head_seq'])
        head_hash = (chain_result['head_hash'] or GENESIS_PREV_HASH).strip()

        signing_manifest = f'{cid}|{head_seq}|{head_hash}|{jsonl_sha256}|{exported_at}'
        bundle_sig = hmac.new(
            signing_secret.encode('utf-8'),
            signing_manifest.encode('utf-8'),
            hashlib.sha256,
        ).hexdigest()

        export_entry = self.record(
            company_id=cid,
            actor_user_id=self.env.user.id if self.env.uid else None,
            action='audit_bundle.exported',
            model_name=self._name,
            res_id=cid,
            legacy_uuid=target_company.sudo().legacy_uuid,
            payload={
                'exported_at': exported_at,
                'entry_count': len(canonical_lines),
                'chain_valid': bool(chain_result['valid']),
                'head_seq': head_seq,
                'head_hash': head_hash,
                'jsonl_sha256': jsonl_sha256,
                'since': since_dt.isoformat() if since_dt else None,
                'until': until_dt.isoformat() if until_dt else None,
                'limit': limit_int,
            },
        )

        return {
            'format': 'polo-audit-evidence-v1',
            'company_id': cid,
            'company_uuid': target_company.sudo().legacy_uuid,
            'exported_at': exported_at,
            'since': since_dt.isoformat() if since_dt else None,
            'until': until_dt.isoformat() if until_dt else None,
            'limit': limit_int,
            'entry_count': len(canonical_lines),
            'valid': bool(chain_result['valid']),
            'chain_verification': chain_result,
            'head_seq': head_seq,
            'head_hash': head_hash,
            'jsonl_sha256': jsonl_sha256,
            'bundle_signature_hmac_sha256': bundle_sig,
            'signature_algorithm': 'HMAC-SHA256',
            'signed_manifest': signing_manifest,
            'jsonl': jsonl_text,
            'export_audit_entry_uuid': export_entry.entry_uuid,
        }

