# -*- coding: utf-8 -*-
import base64
from datetime import datetime, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import secrets
import threading
import time
from unittest.mock import patch

from psycopg2 import DatabaseError

from odoo.exceptions import AccessError, ValidationError
from odoo.tests import HttpCase, TransactionCase, tagged

from ..controllers.internal_api import is_etl_model_allowed
from ..models.mixins import (
    assert_human_actor,
    is_url_allowed_by_egress_policy,
    set_rls_company,
)


@tagged('post_install', '-at_install', 'polo_core', 'bank_enterprise')
class TestBankEnterpriseHardening(TransactionCase):
    """Comprehensive bank-grade security, 4-eyes, WORM hash-chain, BYOK, ontology & query-count proofs."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.company_a = cls.env['res.company'].create({'name': 'Bank Tenant Alpha'})
        cls.company_b = cls.env['res.company'].create({'name': 'Bank Tenant Beta'})

        cls.group_user = cls.env.ref('base.group_user')
        cls.group_polo_admin = cls.env.ref('polo_core.group_polo_admin')
        cls.group_polo_kam = cls.env.ref('polo_core.group_polo_kam')
        cls.group_polo_user = cls.env.ref('polo_core.group_polo_user')
        cls.group_system = cls.env.ref('base.group_system')
        cls.role_admin = cls.env.ref('polo_core.role_admin')

        cls.admin_a1 = cls.env['res.users'].with_context(no_reset_password=True).create({
            'name': 'Alpha Admin Maker',
            'login': 'alpha_maker@bank.test',
            'company_id': cls.company_a.id,
            'company_ids': [(6, 0, [cls.company_a.id])],
            'groups_id': [(6, 0, [cls.group_user.id, cls.group_polo_admin.id])],
            'polo_role_code': 'admin',
            'polo_rbac_role_ids': [(6, 0, [cls.role_admin.id])],
        })
        cls.admin_a2 = cls.env['res.users'].with_context(no_reset_password=True).create({
            'name': 'Alpha Admin Checker',
            'login': 'alpha_checker@bank.test',
            'company_id': cls.company_a.id,
            'company_ids': [(6, 0, [cls.company_a.id])],
            'groups_id': [(6, 0, [cls.group_user.id, cls.group_polo_admin.id])],
            'polo_role_code': 'admin',
            'polo_rbac_role_ids': [(6, 0, [cls.role_admin.id])],
        })
        cls.kam_a = cls.env['res.users'].with_context(no_reset_password=True).create({
            'name': 'Alpha KAM',
            'login': 'alpha_kam@bank.test',
            'company_id': cls.company_a.id,
            'company_ids': [(6, 0, [cls.company_a.id])],
            'groups_id': [(6, 0, [cls.group_user.id, cls.group_polo_kam.id])],
            'polo_role_code': 'kam',
        })
        cls.admin_b = cls.env['res.users'].with_context(no_reset_password=True).create({
            'name': 'Beta Admin',
            'login': 'beta_admin@bank.test',
            'company_id': cls.company_b.id,
            'company_ids': [(6, 0, [cls.company_b.id])],
            'groups_id': [(6, 0, [cls.group_user.id, cls.group_polo_admin.id])],
            'polo_role_code': 'admin',
            'polo_rbac_role_ids': [(6, 0, [cls.role_admin.id])],
        })

    def test_01_tenant_admin_has_no_group_system_and_cannot_mutate_global_rbac(self):
        """BANK-02 & BANK-03: group_polo_admin does NOT imply base.group_system and cannot edit global RBAC."""
        self.assertNotIn(self.group_system, self.group_polo_admin.implied_ids)
        self.assertFalse(self.admin_a1.has_group('base.group_system'))
        self.assertTrue(self.admin_a1.has_group('polo_core.group_polo_admin'))

        # Tenant admin cannot mutate global permission catalog or global system role
        perm = self.env['polo.rbac.permission'].sudo().search([], limit=1)
        with self.assertRaises(AccessError):
            perm.with_user(self.admin_a1).write({'label': 'Tampered'})

        sys_role = self.env.ref('polo_core.role_read_only')
        with self.assertRaises(AccessError):
            sys_role.with_user(self.admin_a1).write({'name': 'Hijacked Role'})

        # ETL allowlist strictly blocks ir.*, res.groups, res.users
        self.assertFalse(is_etl_model_allowed('ir.cron'))
        self.assertFalse(is_etl_model_allowed('ir.config_parameter'))
        self.assertFalse(is_etl_model_allowed('res.groups'))
        self.assertFalse(is_etl_model_allowed('res.users'))
        self.assertTrue(is_etl_model_allowed('polo.bid.workspace'))
        self.assertTrue(is_etl_model_allowed('crm.lead'))

    def test_02_four_eyes_maker_checker_db_and_orm_enforcement(self):
        """BANK-12: 4-Eyes polo.approval.request blocks self-approval at ORM & PG CHECK level, blocks payload tampering, and gates API key minting when dual control is enabled."""
        settings = self.env['polo.org.settings'].sudo().create({
            'company_id': self.company_a.id,
            'require_dual_control': True,
            'dual_control_threshold_micros': 100_000_000_000,
        })
        self.assertTrue(settings.require_dual_control)

        # Without approved 4-Eyes request, single Admin A1 cannot mint API key
        with self.assertRaises(AccessError):
            self.env['polo.api.key'].with_user(self.admin_a1).with_company(self.company_a).mint_key(
                name='Prod MCP Key',
                scopes=['mcp', 'read'],
            )

        # RPC context bypass 'polo_api_key_mint_verified=True' MUST FAIL!
        with self.assertRaises(AccessError):
            (
                self.env['polo.api.key']
                .with_user(self.kam_a)
                .with_company(self.company_a)
                .with_context(polo_api_key_mint_verified=True)
                .create({
                    'company_id': self.company_a.id,
                    'name': 'Forged Context Bypass Key',
                    'key_prefix': 'polo_live_forged',
                    'hashed_key': hashlib.sha256(b'forged-key').hexdigest(),
                    'scopes_json': '["mcp","read"]',
                })
            )

        # Maker A1 submits 4-Eyes request
        req = (
            self.env['polo.approval.request']
            .with_user(self.admin_a1)
            .with_company(self.company_a)
            .submit_request(
                action_type='api_key.mint',
                target_model='polo.api.key',
                payload={'name': 'Prod MCP Key', 'scopes': ['mcp', 'read']},
                reason='Production MCP integration key for Bank Alpha',
            )
        )
        self.assertEqual(req.status, 'pending')
        self.assertEqual(req.maker_user_id, self.admin_a1)

        # Direct ORM mutation of payload or status MUST FAIL
        with self.assertRaises(AccessError):
            req.with_user(self.admin_a1).write({'status': 'approved'})
        with self.assertRaises(AccessError):
            req.with_user(self.admin_a1).write({'payload_json': '{"name":"Evil"}'})

        # Maker A1 self-approval blocked at ORM level
        with self.assertRaises(AccessError):
            req.with_user(self.admin_a1).action_approve(decision_note='Self approve attempt')

        # Raw SQL self-approval blocked at PostgreSQL CHECK constraint level!
        with self.assertRaises(DatabaseError), self.env.cr.savepoint():
            self.env.cr.execute(
                """
                UPDATE polo_approval_request
                   SET status = 'approved', checker_user_id = maker_user_id
                 WHERE id = %s
                """,
                (req.id,),
            )

        # Cross-tenant Checker B blocked!
        with self.assertRaises(AccessError):
            req.sudo().with_user(self.admin_b).action_approve(decision_note='Cross-tenant attempt')

        # Distinct human Checker A2 approves -> succeeds!
        req.with_user(self.admin_a2).with_company(self.company_a).action_approve(
            decision_note='Verified least-privilege read scope.'
        )
        self.assertEqual(req.status, 'approved')
        self.assertEqual(req.checker_user_id, self.admin_a2)

        # Mint succeeds with approved 4-Eyes request & marks request executed
        minted = (
            self.env['polo.api.key']
            .with_user(self.admin_a1)
            .with_company(self.company_a)
            .mint_key(
                name='Prod MCP Key',
                scopes=['mcp', 'read'],
                approval_request_id=req.id,
            )
        )
        self.assertTrue(minted['raw_key'].startswith('polo_live_'))
        req.invalidate_recordset()
        self.assertEqual(req.status, 'executed')

        # Replay of already-executed 4-Eyes request MUST FAIL!
        with self.assertRaises(AccessError):
            self.env['polo.api.key'].with_user(self.admin_a1).with_company(self.company_a).mint_key(
                name='Prod MCP Key',
                scopes=['mcp', 'read'],
                approval_request_id=req.id,
            )

        # 1-Eye emergency containment revoke still works immediately!
        self.assertTrue(minted['record'].with_user(self.admin_a1).action_revoke())

    def test_03_hash_chained_worm_audit_log_and_verify_chain(self):
        """BANK-15: polo.audit.log maintains per-company SHA-256 hash chain with verify_audit_chain() and blocks direct create/update/delete."""
        # Direct ORM create by tenant admin is blocked (must go through record())
        with self.assertRaises(AccessError):
            self.env['polo.audit.log'].with_user(self.admin_a1).create({
                'company_id': self.company_a.id,
                'action': 'forged.event',
                'model_name': 'res.company',
            })

        e1 = self.env['polo.audit.log'].record(
            self.company_a.id, self.admin_a1.id, 'chain.step1', 'res.company', self.company_a.id, payload={'n': 1}
        )
        e2 = self.env['polo.audit.log'].record(
            self.company_a.id, self.admin_a2.id, 'chain.step2', 'res.company', self.company_a.id, payload={'n': 2}
        )
        e3 = self.env['polo.audit.log'].record(
            self.company_a.id, self.admin_a1.id, 'chain.step3', 'res.company', self.company_a.id, payload={'n': 3}
        )

        # Reload trigger-populated chain fields
        (e1 | e2 | e3).invalidate_recordset()
        self.assertEqual(e2.chain_seq, e1.chain_seq + 1)
        self.assertEqual(e3.chain_seq, e2.chain_seq + 1)
        self.assertEqual(e2.prev_hash, e1.entry_hash)
        self.assertEqual(e3.prev_hash, e2.entry_hash)
        self.assertEqual(len(e3.entry_hash), 64)

        res = self.env['polo.audit.log'].with_user(self.admin_a1).verify_audit_chain(self.company_a.id)
        self.assertTrue(res['valid'], msg=f'Audit chain failed verification: {res}')
        self.assertGreaterEqual(res['checked'], 3)
        self.assertEqual(res['head_seq'], e3.chain_seq)
        self.assertEqual(res['head_hash'], e3.entry_hash)
        self.assertIsNone(res['broken_at_seq'])

        # Cross-tenant verify_audit_chain blocked
        with self.assertRaises(AccessError):
            self.env['polo.audit.log'].with_user(self.admin_b).verify_audit_chain(self.company_a.id)

    def test_04_byok_tenant_key_rotation_and_crypto_shredding(self):
        """BANK-11: polo.tenant.key rotates versions cleanly and crypto-shredding permanently destroys key material."""
        TenantKey = self.env['polo.tenant.key'].with_user(self.admin_a1).with_company(self.company_a)
        k1 = TenantKey.ensure_active_key(self.company_a.id)
        self.assertEqual(k1.state, 'active')
        self.assertEqual(k1.key_version, 1)
        self.assertEqual(len(k1.unwrap_dek_for_runtime()), 32)

        # Rotate key -> v1 becomes rotated (still decryptable), v2 becomes active
        k2 = TenantKey.action_rotate_key(self.company_a.id)
        k1.invalidate_recordset()
        self.assertEqual(k1.state, 'rotated')
        self.assertEqual(k2.state, 'active')
        self.assertEqual(k2.key_version, 2)
        self.assertEqual(len(k1.unwrap_dek_for_runtime()), 32)
        self.assertEqual(len(k2.unwrap_dek_for_runtime()), 32)
        self.assertNotEqual(k1.unwrap_dek_for_runtime(), k2.unwrap_dek_for_runtime())

        # Crypto-shred destroys wrapped DEK irreversibly
        k2.with_user(self.admin_a1).action_crypto_shred(reason='Offboarding Bank Alpha')
        k2.invalidate_recordset()
        self.assertEqual(k2.state, 'shredded')
        self.assertFalse(k2.wrapped_dek_b64)
        with self.assertRaises(AccessError):
            k2.unwrap_dek_for_runtime()
        with self.assertRaises(AccessError):
            k2.with_user(self.admin_a1).write({'state': 'active'})
        with self.assertRaises(AccessError):
            k2.with_user(self.admin_a1).unlink()

    def test_05_analytics_domain_injection_and_sensitive_model_blocked(self):
        """ONT-21: polo.analytics.report blocks unbalanced prefix-OR domain injection and sensitive models."""
        Report = self.env['polo.analytics.report'].with_user(self.admin_a1).with_company(self.company_a)

        # Unbalanced prefix-OR injection attempt MUST raise ValidationError
        with self.assertRaises(ValidationError):
            Report.create({
                'company_id': self.company_a.id,
                'name': 'Prefix OR Exfiltration',
                'query_json': json.dumps({
                    'model': 'res.partner',
                    'domain': ['|', ['id', '>', 0]],
                    'fields': ['id', 'name'],
                }),
            })

        # Sensitive model access (res.users, polo.api.key) MUST raise AccessError
        for blocked_model in ('res.users', 'polo.api.key', 'ir.config_parameter', 'polo.tenant.key'):
            with self.assertRaises(AccessError):
                Report.create({
                    'company_id': self.company_a.id,
                    'name': f'Blocked {blocked_model}',
                    'query_json': json.dumps({'model': blocked_model, 'domain': []}),
                })

        # Valid balanced domain succeeds and stays strictly scoped to company_a
        p_a = self.env['res.partner'].sudo().create({
            'name': 'Alpha Visible Co', 'is_company': True, 'company_id': self.company_a.id
        })
        self.env['res.partner'].sudo().create({
            'name': 'Beta Hidden Co', 'is_company': True, 'company_id': self.company_b.id
        })
        valid_rep = Report.create({
            'company_id': self.company_a.id,
            'name': 'Safe Company Partners',
            'query_json': json.dumps({
                'model': 'res.partner',
                'domain': [['is_company', '=', True]],
                'fields': ['id', 'name'],
            }),
        })
        run = valid_rep.action_run_report()
        self.assertEqual(run.status, 'succeeded')
        rows = json.loads(run.result_json)
        returned_ids = {r['id'] for r in rows}
        self.assertIn(p_a.id, returned_ids)
        self.assertFalse(any(r['name'] == 'Beta Hidden Co' for r in rows))

    def test_06_reconcile_batch_cross_tenant_blocked(self):
        """BANK-04: Tenant A KAM cannot call reconcile_batch() on Tenant B's company_id."""
        if 'polo.kam.prospection' not in self.env:
            return
        Prosp = self.env['polo.kam.prospection']
        b_rec = Prosp.sudo().create({
            'company_id': self.company_b.id,
            'source': 'abc',
            'external_id': 'ABC-BETA-1',
            'action_type': 'outreach',
        })

        with self.assertRaises(AccessError):
            Prosp.with_user(self.kam_a).with_company(self.company_a).reconcile_batch(
                company_id=self.company_b.id,
                sync_batch_id='evil-wipe-batch',
                rows=[],
                source='abc',
            )

        b_rec.invalidate_recordset()
        self.assertTrue(b_rec.active)

    def test_07_serum_closed_allowlist_api_actor_block_and_post_approval_freeze(self):
        """ONT-11, ONT-13, BANK-12: SERUM blocks 'api' actor, freezes post-approval config_json, enforces closed propose_only allowlist, covers 'kam' scope, and enforces 4-eyes prod publish."""
        if 'polo.serum.config.version' not in self.env:
            return
        Serum = self.env['polo.serum.config.version']
        self.env['polo.org.settings'].sudo().create({
            'company_id': self.company_a.id,
            'require_dual_control': True,
        })

        # 1. Draft with disallowed autonomy 'auto_apply' (passes old denylist regex, blocked by closed allowlist!)
        bad_auto = Serum.with_user(self.admin_a1).with_company(self.company_a).create({
            'company_id': self.company_a.id,
            'environment': 'staging',
            'config_key': 'agents',
            'policy_name': 'default',
            'config_json': json.dumps({
                'enabled': True,
                'humanApprovalRequired': True,
                'autonomy': 'auto_apply',
                'allowedAgentIds': ['rfp-drafter'],
                'maxConcurrentRuns': 3,
            }),
        })
        # API actor ('api' AND 'api_key') strictly blocked on approve!
        with self.assertRaises(AccessError):
            bad_auto.with_user(self.admin_a1).with_context(polo_actor_type='api').action_approve()

        bad_auto.with_user(self.admin_a1).action_approve()

        # Post-approval config_json mutation MUST FAIL (closes TOCTOU!)
        with self.assertRaises(ValidationError):
            bad_auto.with_user(self.admin_a1).write({'config_json': '{"enabled": false}'})

        bad_auto.with_user(self.admin_a1).action_publish()
        decision = Serum.with_user(self.admin_a1).evaluate_agent_policy(
            self.company_a.id, 'staging', 'rfp-drafter', approval_confirmed=True, active_runs=0
        )
        self.assertFalse(decision['allowed'])
        self.assertIn('allowlist', decision['reason'])

        # 2. Mutating 'kam' scope tool denied when dry_run=False and requireDryRunForWriteTools=True
        tools_cfg = Serum.with_user(self.admin_a1).with_company(self.company_a).create({
            'company_id': self.company_a.id,
            'environment': 'production',
            'config_key': 'tools',
            'policy_name': 'default',
            'config_json': json.dumps({
                'enabled': True,
                'registryMode': 'explicit_allowlist',
                'allowedTools': ['kam_log_prospection', 'sales_toolkits_list'],
                'allowWriteTools': True,
                'requireDryRunForWriteTools': True,
            }),
        })
        tools_cfg.with_user(self.admin_a1).action_approve()
        # Self-publish to production blocked under require_dual_control=True!
        with self.assertRaises(AccessError):
            tools_cfg.with_user(self.admin_a1).action_publish()
        # Distinct Checker A2 publishes cleanly!
        tools_cfg.with_user(self.admin_a2).action_publish()

        kam_no_dry = Serum.with_user(self.admin_a1).evaluate_tool_policy(
            self.company_a.id, 'production', 'kam_log_prospection', dry_run=False
        )
        self.assertFalse(kam_no_dry['allowed'])
        kam_with_dry = Serum.with_user(self.admin_a1).evaluate_tool_policy(
            self.company_a.id, 'production', 'kam_log_prospection', dry_run=True
        )
        self.assertTrue(kam_with_dry['allowed'])

        # 1-Eye emergency rollback works immediately even by admin_a1
        self.assertTrue(tools_cfg.with_user(self.admin_a1).action_rollback())

    def test_08_partner_fields_sync_preserves_subsidiary_jurisdiction_on_write(self):
        """ONT-01: Updating Holding HQ country_id MUST NOT overwrite is_company=True subsidiary country_id."""
        fr = self.env.ref('base.fr')
        de = self.env.ref('base.de')
        us = self.env.ref('base.us')

        hq = self.env['res.partner'].create({
            'name': 'EuroBank Holding SA',
            'is_company': True,
            'company_id': self.company_a.id,
            'country_id': fr.id,
        })
        sub_de = self.env['res.partner'].create({
            'name': 'EuroBank Germany GmbH',
            'is_company': True,
            'parent_id': hq.id,
            'company_id': self.company_a.id,
            'country_id': de.id,
        })
        contact_hq = self.env['res.partner'].create({
            'name': 'Marie HQ Contact',
            'is_company': False,
            'parent_id': hq.id,
            'company_id': self.company_a.id,
        })
        self.assertEqual(sub_de.country_id, de)

        # Updating Holding HQ country to US must preserve subsidiary DE jurisdiction
        hq.write({'country_id': us.id})
        sub_de.invalidate_recordset()
        contact_hq.invalidate_recordset()
        self.assertEqual(sub_de.country_id, de)
        self.assertEqual(contact_hq.country_id, us)

    def test_09_gam_rollups_and_cockpit_snapshot_query_budgets(self):
        """DB Perf: _compute_gam_rollups across 10 GAM accounts <= 8 SQL; get_cockpit_snapshot <= 25 SQL."""
        if 'polo.presales.engine' not in self.env:
            return
        fr = self.env.ref('base.fr')
        de = self.env.ref('base.de')
        gam_parents = self.env['res.partner']
        for i in range(10):
            hq = self.env['res.partner'].create({
                'name': f'Perf GAM Holding {i}',
                'is_company': True,
                'is_global_account': True,
                'account_tier': 'top',
                'company_id': self.company_a.id,
                'country_id': fr.id,
            })
            sub = self.env['res.partner'].create({
                'name': f'Perf GAM Sub {i}',
                'is_company': True,
                'parent_id': hq.id,
                'company_id': self.company_a.id,
                'country_id': de.id,
            })
            self.env['crm.lead'].create({
                'name': f'Perf Deal {i}',
                'type': 'opportunity',
                'company_id': self.company_a.id,
                'partner_id': sub.id,
                'value_micros': 100_000_000_000,
            })
            gam_parents |= hq

        # Flush & invalidate before measuring exact query count
        self.env.flush_all()
        gam_parents.invalidate_recordset()
        q_before = self.env.cr.sql_log_count
        gam_parents._compute_gam_rollups()
        q_delta = self.env.cr.sql_log_count - q_before
        self.assertLessEqual(
            q_delta,
            8,
            f'_compute_gam_rollups ran {q_delta} SQL queries for 10 GAM accounts (budget <= 8).',
        )
        for hq in gam_parents:
            self.assertEqual(hq.global_subsidiary_count, 1)
            self.assertEqual(hq.global_open_pipeline_micros, 100_000_000_000)
            self.assertIn('DE', hq.global_countries_summary)

        # Measure get_cockpit_snapshot query count (full tabs=None <= 25 SQL, single tab <= 12 SQL)
        engine = self.env['polo.presales.engine'].with_company(self.company_a)
        self.env.flush_all()
        q_snap_start = self.env.cr.sql_log_count
        snap = engine.get_cockpit_snapshot()
        q_snap_delta = self.env.cr.sql_log_count - q_snap_start
        self.assertLessEqual(
            q_snap_delta,
            25,
            f'get_cockpit_snapshot(tabs=None) ran {q_snap_delta} SQL queries (budget <= 25).',
        )
        self.assertGreaterEqual(snap['kpis']['open_opportunities'], 10)

        q_tab_start = self.env.cr.sql_log_count
        engine.get_cockpit_snapshot(tabs=['overview'])
        q_tab_delta = self.env.cr.sql_log_count - q_tab_start
        self.assertLessEqual(
            q_tab_delta,
            12,
            f'get_cockpit_snapshot(tabs=[overview]) ran {q_tab_delta} SQL queries (budget <= 12).',
        )

    def test_10_iso_dt_utc_conversion_airgap_egress_rls_guc_and_booking_gdpr(self):
        """Verify _parse_iso_dt UTC offset conversion, air-gap egress lock, PG RLS GUC, and polo.booking GDPR Art. 17 erasure."""
        # 1. PgBouncer-safe SET LOCAL app.current_company_id works cleanly on vanilla PG16
        set_rls_company(self.env, self.company_a.id)
        self.env.cr.execute("SELECT current_setting('app.current_company_id', true)")
        self.assertEqual(self.env.cr.fetchone()[0], str(self.company_a.id))

        # 2. Air-gap egress policy blocks cloud APIs & permits internal cluster/corporate hosts
        with patch.dict(
            os.environ,
            {
                'POLO_DEPLOYMENT_MODE': 'onprem_airgapped',
                'POLO_AIRGAP_ALLOWED_CIDRS': '10.20.0.0/16',
                'POLO_AIRGAP_ALLOWED_HOSTS': 'siem.bank.internal',
            },
        ):
            ok_fx, _ = is_url_allowed_by_egress_policy('https://open.er-api.com/v6/latest/EUR', env=self.env)
            ok_oai, _ = is_url_allowed_by_egress_policy('https://api.openai.com/v1/chat/completions', env=self.env)
            ok_ollama, _ = is_url_allowed_by_egress_policy('http://ollama:11434/api/generate', env=self.env)
            ok_siem, _ = is_url_allowed_by_egress_policy('https://siem.bank.internal/events', env=self.env)
            ok_cidr, _ = is_url_allowed_by_egress_policy('https://10.20.5.12:8443/v1', env=self.env)
            self.assertFalse(ok_fx)
            self.assertFalse(ok_oai)
            self.assertTrue(ok_ollama)
            self.assertTrue(ok_siem)
            self.assertTrue(ok_cidr)
            self.assertEqual(self.env['polo.org.settings'].cron_sync_exchange_rates(), 0)

        # 3. _parse_iso_dt converts timezone offsets accurately to naive UTC
        if 'polo.presales.engine' in self.env:
            from odoo.addons.polo_presales.controllers.plug_and_play_api import _parse_iso_dt

            self.assertEqual(
                _parse_iso_dt('2026-12-15T16:30:00+02:00'),
                datetime(2026, 12, 15, 14, 30, 0),
            )
            self.assertEqual(
                _parse_iso_dt('2026-12-15T09:00:00-05:00'),
                datetime(2026, 12, 15, 14, 0, 0),
            )

        # 4. GDPR Art. 17 erases encrypted polo.booking via email_hash (fixes 0-row bug!)
        if 'polo.booking' in self.env:
            page = self.env['polo.booking.page'].sudo().create({
                'company_id': self.company_a.id,
                'name': 'GDPR Booking Test',
                'slug': 'gdpr-booking-bank-test',
                'owner_id': self.admin_a1.id,
            })
            target_email = 'erasure.subject@bank-client.eu'
            booking = self.env['polo.booking'].sudo().create({
                'company_id': self.company_a.id,
                'booking_page_id': page.id,
                'attendee_name': 'Subject Person',
                'attendee_email_enc': 'enc:v2:t1-v1:nonce:ciphertext',
                'email_hash': hashlib.sha256(target_email.encode('utf-8')).hexdigest(),
                'start_at': datetime(2026, 12, 20, 10, 0, 0),
                'end_at': datetime(2026, 12, 20, 10, 30, 0),
            })
            log = (
                self.env['polo.gdpr.erasure.log']
                .with_user(self.admin_a1)
                .with_company(self.company_a)
                .action_execute_erasure(email=target_email, reason='DSAR-BANK-99')
            )
            counts = json.loads(log.affected_counts_json)
            self.assertEqual(counts.get('polo.booking'), 1)
            booking.invalidate_recordset()
            self.assertFalse(booking.attendee_email_enc)
            self.assertFalse(booking.email_hash)
            self.assertTrue(booking.gdpr_erased)
            self.assertFalse(booking.active)

    def test_11_ciso_audit_round1_closures(self):
        """Regression proofs for CISO QA Round 1 findings: MEDIUM-1 (expires_at immutable), HIGH-3 (expected_payload_sha256 & OWL RPC contracts), HIGH-7 (prod KEK fail-closed & kid-bound shred)."""
        from datetime import timedelta

        # 1. MEDIUM-1: Direct write to expires_at on polo.approval.request MUST be blocked
        req = (
            self.env['polo.approval.request']
            .with_user(self.admin_a1)
            .with_company(self.company_a)
            .submit_request(
                action_type='serum.publish_prod',
                target_model='polo.serum.config.version',
                payload={'version': 99},
                reason='CISO MEDIUM-1 immutability verification',
            )
        )
        with self.assertRaises(AccessError):
            req.with_user(self.admin_a1).write({
                'expires_at': datetime.utcnow() + timedelta(days=365),
            })

        # 2. HIGH-3: action_approve rejects mismatched expected_payload_sha256 and accepts exact match
        with self.assertRaises(ValidationError):
            req.with_user(self.admin_a2).with_company(self.company_a).action_approve(
                decision_note='Wrong digest',
                expected_payload_sha256='0' * 64,
            )
        self.assertEqual(req.status, 'pending')
        req.with_user(self.admin_a2).with_company(self.company_a).action_approve(
            decision_note='Verified exact frozen digest',
            expected_payload_sha256=req.payload_sha256,
        )
        self.assertEqual(req.status, 'approved')

        # 3. HIGH-7: Production/airgap/RLS KEK fails closed without PII_ENCRYPTION_MASTER_KEY
        from ..models.polo_tenant_key import _local_kek_bytes

        with patch.dict(
            os.environ,
            {
                'POLO_ENV': 'production',
                'PII_ENCRYPTION_MASTER_KEY': '',
                'POLO_S2S_SECRET': 'a' * 64,
            },
            clear=False,
        ):
            with self.assertRaises(ValidationError):
                _local_kek_bytes()

        with patch.dict(
            os.environ,
            {
                'POLO_ENV': 'development',
                'POLO_DEPLOYMENT_MODE': 'onprem_airgapped',
                'PII_ENCRYPTION_MASTER_KEY': '',
            },
            clear=False,
        ):
            with self.assertRaises(ValidationError):
                _local_kek_bytes()

        # 4. HIGH-7: tenant_key.shred 4-eyes approval is bound to exact kid (cannot shred wrong key!)
        self.env['polo.org.settings'].sudo().search([('company_id', '=', self.company_a.id)]).unlink()
        self.env['polo.org.settings'].sudo().create({
            'company_id': self.company_a.id,
            'require_dual_control': True,
        })
        TenantKey = self.env['polo.tenant.key'].with_user(self.admin_a1).with_company(self.company_a)
        k_old = TenantKey.action_rotate_key(self.company_a.id)
        k_live = TenantKey.action_rotate_key(self.company_a.id)
        shred_req = (
            self.env['polo.approval.request']
            .with_user(self.admin_a1)
            .with_company(self.company_a)
            .submit_request(
                action_type='tenant_key.shred',
                target_model='polo.tenant.key',
                target_res_id=k_old.id,
                payload={'kid': k_old.kid},
                reason='Retire rotated key only',
            )
        )
        shred_req.with_user(self.admin_a2).with_company(self.company_a).action_approve(
            decision_note='Approved for rotated key only',
            expected_payload_sha256=shred_req.payload_sha256,
        )
        # Attempting to use approval for k_old to shred k_live MUST FAIL!
        with self.assertRaises(AccessError):
            k_live.with_user(self.admin_a1).action_crypto_shred(
                reason='Wrong key target',
                approval_request_id=shred_req.id,
            )
        k_live.invalidate_recordset()
        self.assertEqual(k_live.state, 'active')
        # Using approval for exact k_old succeeds!
        k_old.with_user(self.admin_a1).action_crypto_shred(
            reason='Exact approved rotated key',
            approval_request_id=shred_req.id,
        )
        k_old.invalidate_recordset()
        self.assertEqual(k_old.state, 'shredded')

        # 5. HIGH-3: polo.presales.engine OWL Cockpit RPC contract alignment
        if 'polo.presales.engine' in self.env:
            eng_a1 = self.env['polo.presales.engine'].with_user(self.admin_a1).with_company(self.company_a)
            eng_a2 = self.env['polo.presales.engine'].with_user(self.admin_a2).with_company(self.company_a)
            sub = eng_a1.submit_approval_request(
                action_type='serum.publish_prod',
                summary='OWL Cockpit publish request',
                reason='Testing OWL Cockpit signature without target_model',
            )
            self.assertTrue(sub['ok'])
            queue = eng_a1.get_approval_queue()
            self.assertIn('requests', queue)
            self.assertIn('items', queue)
            self.assertEqual(queue['current_user_id'], self.admin_a1.id)
            self.assertTrue(any(r['id'] == sub['id'] for r in queue['requests']))
            dec = eng_a2.decide_approval_request(
                sub['id'],
                'approve',
                reason='OWL checker reason',
                expected_payload_sha256=sub['payload_sha256'],
            )
            self.assertEqual(dec['status'], 'approved')
            posture = eng_a1.get_system_posture()
            self.assertIn('rls_enforced', posture)
            self.assertEqual(posture['current_user_id'], self.admin_a1.id)
            chain = eng_a1.verify_audit_chain()
            self.assertTrue(chain['valid'])
            self.assertEqual(chain['checked'], chain['checked_count'])

    # ------------------------------------------------------------------
    # Bank Security Wave 2: Real KMS/HSM, SIEM, Signed Bundles, IAM, Yjs
    # ------------------------------------------------------------------

    @staticmethod
    def _start_mock_server(handler_cls):
        server = ThreadingHTTPServer(('127.0.0.1', 0), handler_cls)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, port

    def test_12_vault_transit_azure_kv_hsm_real_kms_and_fail_closed(self):
        """Real in-process HTTP tests for HashiCorp Vault Transit, Azure KV, and PKCS#11 HSM proxy + fail-closed invariants."""
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        from ..controllers.internal_api import verify_s2s_signature

        vault_master = secrets.token_bytes(32)
        s2s_secret = 'b' * 64
        captured = {'vault_calls': [], 'azure_calls': [], 'hsm_calls': []}

        class MockKmsHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send_json(self, code, obj):
                raw = json.dumps(obj).encode('utf-8')
                self.send_response(code)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                length = int(self.headers.get('Content-Length', '0'))
                raw_body = self.rfile.read(length)
                body = json.loads(raw_body.decode('utf-8'))

                # 1. HashiCorp Vault Transit
                if self.path == '/v1/transit/encrypt/polo-kek':
                    if self.headers.get('X-Vault-Token') != 's.bank-vault-test-token':
                        return self._send_json(403, {'errors': ['permission denied']})
                    captured['vault_calls'].append(('encrypt', self.headers.get('X-Vault-Namespace')))
                    pt = base64.b64decode(body['plaintext'])
                    ctx = base64.b64decode(body['context'])
                    nonce = secrets.token_bytes(12)
                    ct = AESGCM(vault_master).encrypt(nonce, pt, ctx)
                    token = 'vault:v1:' + base64.b64encode(nonce + ct).decode('ascii')
                    return self._send_json(200, {'data': {'ciphertext': token}})

                if self.path == '/v1/transit/decrypt/polo-kek':
                    if self.headers.get('X-Vault-Token') != 's.bank-vault-test-token':
                        return self._send_json(403, {'errors': ['permission denied']})
                    captured['vault_calls'].append(('decrypt', self.headers.get('X-Vault-Namespace')))
                    ct_str = body['ciphertext']
                    if not ct_str.startswith('vault:v1:'):
                        return self._send_json(400, {'errors': ['bad ciphertext prefix']})
                    blob = base64.b64decode(ct_str[len('vault:v1:'):])
                    ctx = base64.b64decode(body['context'])
                    try:
                        pt = AESGCM(vault_master).decrypt(blob[:12], blob[12:], ctx)
                    except Exception:
                        return self._send_json(400, {'errors': ['invalid context/AAD']})
                    return self._send_json(200, {'data': {'plaintext': base64.b64encode(pt).decode('ascii')}})

                # 2. Azure Key Vault
                if self.path.startswith('/keys/polo-kek/v1/wrapkey'):
                    if self.headers.get('Authorization') != 'Bearer test-azure-jwt':
                        return self._send_json(401, {'error': 'unauthorized'})
                    if body.get('alg') != 'RSA-OAEP-256':
                        return self._send_json(400, {'error': 'bad alg'})
                    captured['azure_calls'].append('wrapkey')
                    pad = '=' * ((4 - len(body['value']) % 4) % 4)
                    raw_dek = base64.urlsafe_b64decode(body['value'] + pad)
                    nonce = secrets.token_bytes(12)
                    ct = AESGCM(vault_master).encrypt(nonce, raw_dek, b'azure-kv-aad')
                    wrapped = base64.urlsafe_b64encode(nonce + ct).decode('ascii').rstrip('=')
                    return self._send_json(200, {'kid': 'https://kv/keys/polo-kek/v1', 'value': wrapped})

                if self.path.startswith('/keys/polo-kek/v1/unwrapkey'):
                    if self.headers.get('Authorization') != 'Bearer test-azure-jwt':
                        return self._send_json(401, {'error': 'unauthorized'})
                    captured['azure_calls'].append('unwrapkey')
                    pad = '=' * ((4 - len(body['value']) % 4) % 4)
                    blob = base64.urlsafe_b64decode(body['value'] + pad)
                    raw_dek = AESGCM(vault_master).decrypt(blob[:12], blob[12:], b'azure-kv-aad')
                    val = base64.urlsafe_b64encode(raw_dek).decode('ascii').rstrip('=')
                    return self._send_json(200, {'kid': 'https://kv/keys/polo-kek/v1', 'value': val})

                # 3. PKCS#11 HSM / polo-engine S2S-HMAC proxy
                if self.path in ('/v1/crypto/wrap-dek', '/v1/crypto/unwrap-dek'):
                    ok, status, err = verify_s2s_signature(
                        secret=s2s_secret,
                        timestamp_header=self.headers.get('X-Polo-S2S-Timestamp'),
                        signature_header=self.headers.get('X-Polo-S2S-Signature'),
                        method='POST',
                        path=self.path,
                        raw_body=raw_body,
                    )
                    if not ok:
                        return self._send_json(status, {'error': err})
                    if self.path == '/v1/crypto/wrap-dek':
                        captured['hsm_calls'].append('wrap-dek')
                        pad = '=' * ((4 - len(body['dek_b64']) % 4) % 4)
                        raw_dek = base64.urlsafe_b64decode(body['dek_b64'] + pad)
                        nonce = secrets.token_bytes(12)
                        aad = body['tenant_id'].encode('utf-8')
                        ct = AESGCM(vault_master).encrypt(nonce, raw_dek, aad)
                        wrapped = 'hsm:v1:' + base64.urlsafe_b64encode(nonce + ct).decode('ascii').rstrip('=')
                        return self._send_json(200, {'wrapped_dek': wrapped, 'kid': body['kid'], 'key_fingerprint': '0123456789abcdef'})
                    captured['hsm_calls'].append('unwrap-dek')
                    w = body['wrapped_dek'][len('hsm:v1:'):]
                    pad = '=' * ((4 - len(w) % 4) % 4)
                    blob = base64.urlsafe_b64decode(w + pad)
                    raw_dek = AESGCM(vault_master).decrypt(blob[:12], blob[12:], body['tenant_id'].encode('utf-8'))
                    return self._send_json(200, {
                        'dek_b64': base64.urlsafe_b64encode(raw_dek).decode('ascii').rstrip('='),
                        'kid': 'k',
                        'key_fingerprint': '0123456789abcdef',
                    })

                return self._send_json(404, {'error': 'not found'})

        server, port = self._start_mock_server(MockKmsHandler)
        try:
            TenantKey = self.env['polo.tenant.key'].with_user(self.admin_a1).with_company(self.company_a)

            # (a) Vault Transit real wrap + unwrap (host pinned via VAULT_ADDR)
            vault_uri = f'http://127.0.0.1:{port}/v1/transit/keys/polo-kek'
            with patch.dict(
                os.environ,
                {
                    'VAULT_ADDR': f'http://127.0.0.1:{port}',
                    'POLO_KMS_ALLOWED_HOSTS': f'127.0.0.1:{port}',
                    'VAULT_TOKEN': 's.bank-vault-test-token',
                    'VAULT_NAMESPACE': 'bank-eu',
                },
                clear=False,
            ):
                vk = TenantKey.action_rotate_key(
                    company_id=self.company_a.id,
                    kek_provider='vault_transit',
                    kek_uri=vault_uri,
                )
                self.assertEqual(vk.kek_provider, 'vault_transit')
                self.assertTrue(vk.sudo().wrapped_dek_b64.startswith('vault:v1:'))
                dek_1 = vk.unwrap_dek_for_runtime()
                dek_2 = vk.unwrap_dek_for_runtime()
                self.assertEqual(len(dek_1), 32)
                self.assertEqual(dek_1, dek_2)
                self.assertEqual(captured['vault_calls'][0], ('encrypt', 'bank-eu'))
                self.assertEqual(captured['vault_calls'][1], ('decrypt', 'bank-eu'))

            # (a2) CRITICAL-3: Unpinned KMS host MUST fail closed BEFORE sending VAULT_TOKEN / AZURE_KV_ACCESS_TOKEN / S2S HMAC!
            with patch.dict(
                os.environ,
                {
                    'VAULT_ADDR': 'https://vault.bank.internal:8200',
                    'POLO_KMS_ALLOWED_HOSTS': '',
                    'POLO_HSM_PROXY_URL': 'http://polo-engine:8090',
                    'VAULT_TOKEN': 's.bank-vault-test-token',
                    'AZURE_KV_ACCESS_TOKEN': 'test-azure-jwt',
                    'POLO_S2S_SECRET': s2s_secret,
                },
                clear=False,
            ):
                for prov, evil_uri in (
                    ('vault_transit', f'http://127.0.0.1:{port}/v1/transit/keys/polo-kek'),
                    ('azure_kv', f'http://127.0.0.1:{port}/keys/polo-kek/v1'),
                    ('pkcs11_hsm', f'http://127.0.0.1:{port}'),
                ):
                    with self.assertRaises(ValidationError):
                        TenantKey.action_rotate_key(
                            company_id=self.company_a.id,
                            kek_provider=prov,
                            kek_uri=evil_uri,
                        )

            # (b) FAIL-CLOSED: missing VAULT_TOKEN MUST raise ValidationError (NEVER falls back to local KEK!)
            with patch.dict(
                os.environ,
                {
                    'VAULT_ADDR': f'http://127.0.0.1:{port}',
                    'POLO_KMS_ALLOWED_HOSTS': f'127.0.0.1:{port}',
                    'VAULT_TOKEN': '',
                },
                clear=False,
            ):
                with self.assertRaises(ValidationError):
                    TenantKey.action_rotate_key(
                        company_id=self.company_a.id,
                        kek_provider='vault_transit',
                        kek_uri=vault_uri,
                    )
                with self.assertRaises(ValidationError):
                    vk.unwrap_dek_for_runtime()

            # (c) FAIL-CLOSED: missing kek_uri MUST raise ValidationError
            with patch.dict(os.environ, {'VAULT_TOKEN': 's.bank-vault-test-token'}, clear=False):
                with self.assertRaises(ValidationError):
                    TenantKey.action_rotate_key(
                        company_id=self.company_a.id,
                        kek_provider='vault_transit',
                        kek_uri='',
                    )

            # (d) FAIL-CLOSED: unreachable Vault server MUST raise ValidationError
            with patch.dict(
                os.environ,
                {
                    'VAULT_ADDR': 'http://127.0.0.1:1',
                    'POLO_KMS_ALLOWED_HOSTS': '127.0.0.1:1',
                    'VAULT_TOKEN': 's.bank-vault-test-token',
                },
                clear=False,
            ):
                with self.assertRaises(ValidationError):
                    TenantKey.action_rotate_key(
                        company_id=self.company_a.id,
                        kek_provider='vault_transit',
                        kek_uri='http://127.0.0.1:1/v1/transit/keys/polo-kek',
                    )

            # (e) FAIL-CLOSED: air-gap egress policy blocks external cloud Vault host
            with patch.dict(
                os.environ,
                {
                    'POLO_DEPLOYMENT_MODE': 'onprem_airgapped',
                    'VAULT_ADDR': 'https://api.openai.com',
                    'POLO_KMS_ALLOWED_HOSTS': '',
                    'VAULT_TOKEN': 's.bank-vault-test-token',
                },
                clear=False,
            ):
                with self.assertRaises(ValidationError):
                    TenantKey.action_rotate_key(
                        company_id=self.company_a.id,
                        kek_provider='vault_transit',
                        kek_uri='https://api.openai.com/v1/transit/keys/polo-kek',
                    )

            # (f) Azure Key Vault wrap + unwrap (host pinned via POLO_KMS_ALLOWED_HOSTS)
            azure_uri = f'http://127.0.0.1:{port}/keys/polo-kek/v1'
            with patch.dict(
                os.environ,
                {
                    'POLO_KMS_ALLOWED_HOSTS': f'127.0.0.1:{port}',
                    'AZURE_KV_ACCESS_TOKEN': 'test-azure-jwt',
                },
                clear=False,
            ):
                ak = TenantKey.action_rotate_key(
                    company_id=self.company_a.id,
                    kek_provider='azure_kv',
                    kek_uri=azure_uri,
                )
                self.assertEqual(ak.kek_provider, 'azure_kv')
                self.assertEqual(len(ak.unwrap_dek_for_runtime()), 32)
                self.assertEqual(captured['azure_calls'], ['wrapkey', 'unwrapkey'])

            # (g) PKCS#11 HSM S2S-HMAC proxy wrap + unwrap (host pinned via POLO_HSM_PROXY_URL)
            hsm_uri = f'http://127.0.0.1:{port}'
            with patch.dict(
                os.environ,
                {
                    'POLO_HSM_PROXY_URL': hsm_uri,
                    'POLO_KMS_ALLOWED_HOSTS': f'127.0.0.1:{port}',
                    'POLO_S2S_SECRET': s2s_secret,
                },
                clear=False,
            ):
                hk = TenantKey.action_rotate_key(
                    company_id=self.company_a.id,
                    kek_provider='pkcs11_hsm',
                    kek_uri=hsm_uri,
                )
                self.assertEqual(hk.kek_provider, 'pkcs11_hsm')
                self.assertTrue(hk.sudo().wrapped_dek_b64.startswith('hsm:v1:'))
                self.assertEqual(len(hk.unwrap_dek_for_runtime()), 32)
                self.assertEqual(captured['hsm_calls'], ['wrap-dek', 'unwrap-dek'])
        finally:
            server.shutdown()
            server.server_close()

    def test_13_aws_kms_sigv4_real_encrypt_decrypt_and_fail_closed(self):
        """Verify AWS Signature Version 4 canonical signing + real in-process AWS KMS Encrypt/Decrypt round-trip."""
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        from ..models.polo_tenant_key import _sign_aws_sigv4

        test_ak = 'TESTKEYIDEXAMPLE1234'
        test_sk = 'test-aws-secret-key-material-for-sigv4-unit-test-0001'
        test_region = 'eu-west-1'
        fixed_dt = datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)

        # 1. Deterministic SigV4 canonical signature verification
        sample_body = b'{"KeyId":"arn:aws:kms:eu-west-1:123456789012:key/k1"}'
        signed = _sign_aws_sigv4(
            method='POST',
            url='https://kms.eu-west-1.amazonaws.com/',
            headers={
                'Content-Type': 'application/x-amz-json-1.1',
                'X-Amz-Target': 'TrentService.Encrypt',
            },
            body_bytes=sample_body,
            access_key=test_ak,
            secret_key=test_sk,
            region=test_region,
            service='kms',
            amz_datetime=fixed_dt,
            session_token='sess-tok-1',
        )
        self.assertEqual(signed['X-Amz-Date'], '20261225T120000Z')
        self.assertEqual(signed['X-Amz-Security-Token'], 'sess-tok-1')
        self.assertIn(f'AWS4-HMAC-SHA256 Credential={test_ak}/20261225/{test_region}/kms/aws4_request', signed['Authorization'])
        self.assertIn('SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target', signed['Authorization'])

        # 2. In-process AWS KMS mock server validating SigV4 signature & EncryptionContext AAD
        kms_master = secrets.token_bytes(32)
        seen_targets = []

        class MockAwsKmsHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def _send_json(self, code, obj):
                raw = json.dumps(obj).encode('utf-8')
                self.send_response(code)
                self.send_header('Content-Type', 'application/x-amz-json-1.1')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                length = int(self.headers.get('Content-Length', '0'))
                raw_body = self.rfile.read(length)
                auth_hdr = self.headers.get('Authorization') or ''
                amz_date = self.headers.get('X-Amz-Date') or ''
                target = self.headers.get('X-Amz-Target') or ''
                if not auth_hdr.startswith(f'AWS4-HMAC-SHA256 Credential={test_ak}/'):
                    return self._send_json(403, {'__type': 'UnrecognizedClientException'})
                # Recompute SigV4 server-side to prove exact canonical signature match!
                dt_parsed = datetime.strptime(amz_date, '%Y%m%dT%H%M%SZ').replace(tzinfo=timezone.utc)
                recomputed = _sign_aws_sigv4(
                    method='POST',
                    url=f"http://{self.headers.get('Host')}{self.path}",
                    headers={
                        'Content-Type': self.headers.get('Content-Type', ''),
                        'X-Amz-Target': target,
                    },
                    body_bytes=raw_body,
                    access_key=test_ak,
                    secret_key=test_sk,
                    region=test_region,
                    service='kms',
                    amz_datetime=dt_parsed,
                    session_token=self.headers.get('X-Amz-Security-Token'),
                )
                if not hmac.compare_digest(recomputed['Authorization'], auth_hdr):
                    return self._send_json(403, {'__type': 'InvalidSignatureException'})

                body = json.loads(raw_body.decode('utf-8'))
                enc_ctx = body.get('EncryptionContext') or {}
                aad_b64 = enc_ctx.get('aad')
                if not aad_b64:
                    return self._send_json(400, {'__type': 'InvalidCiphertextException'})
                aad = base64.b64decode(aad_b64)
                seen_targets.append(target)

                if target == 'TrentService.Encrypt':
                    pt = base64.b64decode(body['Plaintext'])
                    nonce = secrets.token_bytes(12)
                    ct = AESGCM(kms_master).encrypt(nonce, pt, aad)
                    return self._send_json(200, {
                        'KeyId': body['KeyId'],
                        'CiphertextBlob': base64.b64encode(nonce + ct).decode('ascii'),
                    })
                if target == 'TrentService.Decrypt':
                    blob = base64.b64decode(body['CiphertextBlob'])
                    pt = AESGCM(kms_master).decrypt(blob[:12], blob[12:], aad)
                    return self._send_json(200, {
                        'KeyId': body['KeyId'],
                        'Plaintext': base64.b64encode(pt).decode('ascii'),
                    })
                return self._send_json(400, {'__type': 'UnknownOperationException'})

        server, port = self._start_mock_server(MockAwsKmsHandler)
        try:
            TenantKey = self.env['polo.tenant.key'].with_user(self.admin_a1).with_company(self.company_a)
            arn = 'arn:aws:kms:eu-west-1:123456789012:key/polo-bank-byok-001'
            with patch.dict(
                os.environ,
                {
                    'AWS_ACCESS_KEY_ID': test_ak,
                    'AWS_SECRET_ACCESS_KEY': test_sk,
                    'AWS_SESSION_TOKEN': 'temp-sts-token',
                    'AWS_REGION': test_region,
                    'AWS_KMS_ENDPOINT_URL': f'http://127.0.0.1:{port}/',
                    'POLO_KMS_ALLOWED_HOSTS': f'127.0.0.1:{port}',
                },
                clear=False,
            ):
                k = TenantKey.action_rotate_key(
                    company_id=self.company_a.id,
                    kek_provider='aws_kms',
                    kek_uri=arn,
                )
                self.assertEqual(k.kek_provider, 'aws_kms')
                dek = k.unwrap_dek_for_runtime()
                self.assertEqual(len(dek), 32)
                self.assertEqual(seen_targets, ['TrentService.Encrypt', 'TrentService.Decrypt'])

            # HIGH-4: Malicious AWS KMS ARN region URL-authority injection MUST fail closed BEFORE any network call!
            with patch.dict(
                os.environ,
                {
                    'AWS_ACCESS_KEY_ID': test_ak,
                    'AWS_SECRET_ACCESS_KEY': test_sk,
                    'AWS_SESSION_TOKEN': 'temp-sts-token',
                    'AWS_KMS_ENDPOINT_URL': '',
                    'POLO_KMS_ALLOWED_HOSTS': '',
                },
                clear=False,
            ):
                for evil_arn in (
                    'arn:aws:kms:eu-west-1.attacker.example?:123456789012:key/11111111-1111-1111-1111-111111111111',
                    'arn:aws:kms:x@attacker.example/:123456789012:key/11111111-1111-1111-1111-111111111111',
                    'arn:aws:kms:eu-west-1#attacker.example:123456789012:key/k1',
                ):
                    with self.assertRaises(ValidationError):
                        TenantKey.action_rotate_key(
                            company_id=self.company_a.id,
                            kek_provider='aws_kms',
                            kek_uri=evil_arn,
                        )
            ok_userinfo, _ = is_url_allowed_by_egress_policy(
                'https://user:pass@siem.bank.example/hec', env=self.env, allow_internal_services=False
            )
            self.assertFalse(ok_userinfo)

            # Fail-closed when AWS credentials missing
            with patch.dict(
                os.environ,
                {'AWS_ACCESS_KEY_ID': '', 'AWS_SECRET_ACCESS_KEY': ''},
                clear=False,
            ):
                with self.assertRaises(ValidationError):
                    TenantKey.action_rotate_key(
                        company_id=self.company_a.id,
                        kek_provider='aws_kms',
                        kek_uri=arn,
                    )
        finally:
            server.shutdown()
            server.server_close()

    def test_14_siem_sinks_splunk_hec_cef_webhook_and_airgap_egress(self):
        """Verify polo.siem.sink Splunk HEC, ArcSight CEF 0, HMAC webhook, CRITICAL-1 env allowlist, HIGH-1 SSRF & 302 block, LOW-1 cron cursor, and 10-failure auto-disable."""
        received = []

        class MockSiemHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                if self.path == '/redirect-trap':
                    self.send_response(302)
                    self.send_header('Location', 'http://169.254.169.254/latest/meta-data/')
                    self.send_header('Content-Length', '0')
                    self.end_headers()
                    return
                length = int(self.headers.get('Content-Length', '0'))
                raw_body = self.rfile.read(length)
                received.append({
                    'path': self.path,
                    'auth': self.headers.get('Authorization'),
                    'sig': self.headers.get('X-Polo-SIEM-Signature'),
                    'content_type': self.headers.get('Content-Type'),
                    'body': raw_body,
                })
                resp = b'{"text":"Success","code":0}'
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

        server, port = self._start_mock_server(MockSiemHandler)
        try:
            audit_rec = self.env['polo.audit.log'].record(
                self.company_a.id,
                self.admin_a1.id,
                'api_key.mint',
                'polo.api.key',
                42,
                payload={'name': 'SIEM Verified Key'},
                ip_address='10.20.30.40',
            )
            audit_rec.invalidate_recordset()

            SiemSink = self.env['polo.siem.sink'].with_user(self.admin_a1).with_company(self.company_a)

            # 0. CRITICAL-1: Tenant admin MUST NOT read arbitrary host secrets via auth_token_env_var!
            for forbidden_var in ('PII_ENCRYPTION_MASTER_KEY', 'POLO_S2S_SECRET', 'VAULT_TOKEN', 'AWS_SECRET_ACCESS_KEY'):
                with self.assertRaises(ValidationError):
                    SiemSink.create({
                        'company_id': self.company_a.id,
                        'name': f'Exfil {forbidden_var}',
                        'sink_type': 'splunk_hec',
                        'endpoint_url': 'https://siem.bank.example/hec',
                        'auth_token_env_var': forbidden_var,
                    })

            # 1. ArcSight CEF 0 formatting verification
            cef_str = SiemSink.format_cef(audit_rec)
            self.assertTrue(cef_str.startswith('CEF:0|Polo360|CRM|18.0|api_key.mint|'))
            self.assertIn('src=10.20.30.40', cef_str)
            self.assertIn(f'suser=user:{self.admin_a1.id}', cef_str)
            self.assertIn(f'cs1={self.company_a.id}', cef_str)
            self.assertIn(f'cs3={audit_rec.entry_hash}', cef_str)

            # 2. Splunk HEC real HTTP dispatch reading token strictly from POLO_SIEM_* env var
            splunk_sink = SiemSink.create({
                'company_id': self.company_a.id,
                'name': 'Bank Splunk HEC',
                'sink_type': 'splunk_hec',
                'endpoint_url': f'http://127.0.0.1:{port}/services/collector/event',
                'auth_token_env_var': 'POLO_SIEM_TEST_SPLUNK_TOKEN',
                'min_severity': 'medium',
            })

            # HIGH-1: In SaaS mode WITHOUT POLO_SIEM_ALLOWED_HOSTS opt-in, loopback & internal cluster hosts MUST be blocked!
            with patch.dict(
                os.environ,
                {
                    'POLO_DEPLOYMENT_MODE': 'saas_pooled',
                    'POLO_SIEM_ALLOWED_HOSTS': '',
                    'POLO_SIEM_TEST_SPLUNK_TOKEN': 'splunk-hec-secret-999',
                },
                clear=False,
            ):
                ssrf_res = splunk_sink.dispatch_event(audit_rec)
                self.assertFalse(ssrf_res['dispatched'])
                self.assertTrue(ssrf_res.get('blocked_by_egress'))
                ok_cluster, _ = is_url_allowed_by_egress_policy(
                    'http://polo-engine:8090/v1/crypto/wrap-dek',
                    env=self.env,
                    allow_internal_services=False,
                )
                self.assertFalse(ok_cluster)

            # Reset consecutive_failures before positive dispatch with explicit test allowlist
            splunk_sink.sudo().write({'consecutive_failures': 0, 'enabled': True, 'auto_disabled_at': False})

            with patch.dict(
                os.environ,
                {
                    'POLO_SIEM_ALLOWED_HOSTS': f'127.0.0.1:{port}',
                    'POLO_SIEM_TEST_SPLUNK_TOKEN': 'splunk-hec-secret-999',
                },
                clear=False,
            ):
                res = splunk_sink.dispatch_event(audit_rec)
                self.assertTrue(res['dispatched'])
                self.assertEqual(res['status_code'], 200)
                test_res = splunk_sink.action_test_sink()
                self.assertTrue(test_res['dispatched'])

            self.assertEqual(len(received), 2)
            self.assertEqual(received[0]['auth'], 'Splunk splunk-hec-secret-999')
            hec_json = json.loads(received[0]['body'].decode('utf-8'))
            self.assertEqual(hec_json['sourcetype'], 'polo:audit')
            self.assertEqual(hec_json['event']['action'], 'api_key.mint')
            self.assertEqual(hec_json['event']['entry_hash'], audit_rec.entry_hash)
            self.assertTrue(splunk_sink.last_success_at)
            self.assertEqual(splunk_sink.consecutive_failures, 0)

            # HIGH-1: HTTP 302 redirect to metadata IP MUST be rejected by NoRedirectHandler!
            redir_sink = SiemSink.create({
                'company_id': self.company_a.id,
                'name': 'Redirect Trap SIEM',
                'sink_type': 'splunk_hec',
                'endpoint_url': f'http://127.0.0.1:{port}/redirect-trap',
                'min_severity': 'info',
            })
            with patch.dict(os.environ, {'POLO_SIEM_ALLOWED_HOSTS': f'127.0.0.1:{port}'}, clear=False):
                res_redir = redir_sink.dispatch_event(audit_rec)
                self.assertFalse(res_redir['dispatched'])
                self.assertTrue(res_redir.get('blocked_by_egress'))
            redir_sink.sudo().write({'enabled': False})

            # 3. CEF over HTTP dispatch
            cef_sink = SiemSink.create({
                'company_id': self.company_a.id,
                'name': 'ArcSight Collector',
                'sink_type': 'syslog_cef_http',
                'endpoint_url': f'http://127.0.0.1:{port}/cef',
                'min_severity': 'info',
            })
            with patch.dict(os.environ, {'POLO_SIEM_ALLOWED_HOSTS': f'127.0.0.1:{port}'}, clear=False):
                res_cef = cef_sink.dispatch_event(audit_rec)
                self.assertTrue(res_cef['dispatched'])
            self.assertTrue(received[2]['body'].decode('utf-8').startswith('CEF:0|Polo360|CRM|18.0|api_key.mint|'))

            # 4. Signed HMAC-SHA256 webhook SIEM sink
            hmac_sink = SiemSink.create({
                'company_id': self.company_a.id,
                'name': 'SOC Webhook',
                'sink_type': 'webhook_hmac',
                'endpoint_url': f'http://127.0.0.1:{port}/soc-webhook',
                'auth_token_env_var': 'POLO_SIEM_TEST_HMAC_SECRET',
                'min_severity': 'low',
            })
            with patch.dict(
                os.environ,
                {
                    'POLO_SIEM_ALLOWED_HOSTS': f'127.0.0.1:{port}',
                    'POLO_SIEM_TEST_HMAC_SECRET': 'soc-webhook-hmac-secret-xyz',
                },
                clear=False,
            ):
                res_wh = hmac_sink.dispatch_event(audit_rec)
                self.assertTrue(res_wh['dispatched'])
            expected_sig = 'sha256=' + hmac.new(
                b'soc-webhook-hmac-secret-xyz',
                received[3]['body'],
                hashlib.sha256,
            ).hexdigest()
            self.assertEqual(received[3]['sig'], expected_sig)

            # 4b. LOW-1: Scheduled cron forwarder streams pending WORM audit logs and advances cursor!
            with patch.dict(
                os.environ,
                {
                    'POLO_SIEM_ALLOWED_HOSTS': f'127.0.0.1:{port}',
                    'POLO_SIEM_TEST_SPLUNK_TOKEN': 'splunk-hec-secret-999',
                    'POLO_SIEM_TEST_HMAC_SECRET': 'soc-webhook-hmac-secret-xyz',
                },
                clear=False,
            ):
                forwarded = self.env['polo.siem.sink'].sudo().cron_dispatch_pending_audit_logs(batch_size=50)
                self.assertGreaterEqual(forwarded, 1)
                splunk_sink.invalidate_recordset()
                self.assertGreaterEqual(splunk_sink.last_dispatched_audit_id, audit_rec.id)

            # 5. Air-gap egress policy blocks public cloud SIEM URL BEFORE opening socket + auto-disables at 10 failures
            blocked_sink = SiemSink.create({
                'company_id': self.company_a.id,
                'name': 'Blocked External Cloud SIEM',
                'sink_type': 'splunk_hec',
                'endpoint_url': 'https://api.openai.com/services/collector',
                'min_severity': 'info',
            })
            with patch.dict(os.environ, {'POLO_DEPLOYMENT_MODE': 'onprem_airgapped', 'POLO_SIEM_ALLOWED_HOSTS': ''}, clear=False):
                for _ in range(10):
                    r = blocked_sink.dispatch_event(audit_rec)
                    self.assertFalse(r['dispatched'])
                    self.assertTrue(r.get('blocked_by_egress'))
            blocked_sink.invalidate_recordset()
            self.assertFalse(blocked_sink.enabled)
            self.assertEqual(blocked_sink.consecutive_failures, 10)
            self.assertTrue(blocked_sink.auto_disabled_at)
        finally:
            server.shutdown()
            server.server_close()

    def test_15_signed_audit_evidence_bundle_and_cross_tenant_isolation(self):
        """Verify polo.audit.log.export_evidence_bundle() produces signed canonical JSONL, verifies HMAC, logs export, and blocks cross-tenant export."""
        signing_secret = 'c' * 64
        self.env['polo.audit.log'].record(
            self.company_a.id, self.admin_a1.id, 'evidence.step1', 'res.company', self.company_a.id, payload={'v': 1}
        )
        self.env['polo.audit.log'].record(
            self.company_a.id, self.admin_a2.id, 'evidence.step2', 'res.company', self.company_a.id, payload={'v': 2}
        )

        with patch.dict(os.environ, {'POLO_S2S_SECRET': signing_secret}, clear=False):
            bundle = (
                self.env['polo.audit.log']
                .with_user(self.admin_a1)
                .with_company(self.company_a)
                .export_evidence_bundle(company_id=self.company_a.id, limit=5000)
            )
            self.assertTrue(bundle['valid'])
            self.assertEqual(bundle['company_id'], self.company_a.id)
            self.assertGreaterEqual(bundle['entry_count'], 2)

            # Recompute SHA-256 of JSONL and HMAC-SHA256 over canonical manifest
            recomputed_sha = hashlib.sha256(bundle['jsonl'].encode('utf-8')).hexdigest()
            self.assertEqual(bundle['jsonl_sha256'], recomputed_sha)
            expected_manifest = (
                f"{bundle['company_id']}|{bundle['head_seq']}|{bundle['head_hash']}|"
                f"{bundle['jsonl_sha256']}|{bundle['exported_at']}"
            )
            expected_hmac = hmac.new(
                signing_secret.encode('utf-8'),
                expected_manifest.encode('utf-8'),
                hashlib.sha256,
            ).hexdigest()
            self.assertEqual(bundle['bundle_signature_hmac_sha256'], expected_hmac)

            # Verify immutable audit_bundle.exported event was written
            export_audit = self.env['polo.audit.log'].sudo().search([
                ('company_id', '=', self.company_a.id),
                ('entry_uuid', '=', bundle['export_audit_entry_uuid']),
            ], limit=1)
            self.assertEqual(export_audit.action, 'audit_bundle.exported')

            # Cross-tenant export by Beta Admin MUST raise AccessError
            with self.assertRaises(AccessError):
                (
                    self.env['polo.audit.log']
                    .with_user(self.admin_b)
                    .with_company(self.company_b)
                    .export_evidence_bundle(company_id=self.company_a.id)
                )

            # Verify polo.presales.engine wrappers if installed
            if 'polo.presales.engine' in self.env:
                eng = self.env['polo.presales.engine'].with_user(self.admin_a1).with_company(self.company_a)
                eng_bundle = eng.export_audit_bundle(limit=100)
                self.assertTrue(eng_bundle['valid'])
                summary = eng.get_security_posture_summary()
                self.assertIn('siem_sinks_total', summary)
                self.assertIn('ip_allowlist_cidrs', summary)
                self.assertIn('active_tenant_key_has_external_kms', summary)
                self.assertIn('scim_enabled', summary)

    def test_16_yjs_durable_snapshot_and_org_settings_iam_policy(self):
        """Verify polo.yjs.document durable upsert/read isolation and polo.org.settings CIDR & OIDC JSON validation."""
        # 1. Durable Yjs document upsert & read with strict tenant isolation
        YjsDoc = self.env['polo.yjs.document'].with_user(self.admin_a1).with_company(self.company_a)
        doc1 = YjsDoc.upsert_snapshot(
            company_id=self.company_a.id,
            doc_id='rfp-proposal-101',
            state_b64='AQIDBA==',
            updated_by_id=self.admin_a1.id,
            state_vector_b64='AA==',
        )
        self.assertEqual(doc1.doc_id, 'rfp-proposal-101')
        self.assertEqual(doc1.state_b64, 'AQIDBA==')

        # Upsert updates same row cleanly (non-superuser binds updated_by_id to self.env.uid!)
        doc1_updated = YjsDoc.upsert_snapshot(
            company_id=self.company_a.id,
            doc_id='rfp-proposal-101',
            state_b64='BQYHCA==',
            updated_by_id=self.admin_a2.id,
        )
        self.assertEqual(doc1_updated.id, doc1.id)
        self.assertEqual(doc1_updated.state_b64, 'BQYHCA==')
        self.assertEqual(doc1_updated.updated_by_id, self.admin_a1)

        # CRITICAL-2: Cross-tenant get_snapshot & upsert_snapshot MUST raise AccessError!
        doc_b = self.env['polo.yjs.document'].sudo().upsert_snapshot(
            company_id=self.company_b.id,
            doc_id='rfp-proposal-101',
            state_b64='QkVUQQ==',
            updated_by_id=self.admin_b.id,
        )
        self.assertNotEqual(doc_b.id, doc1.id)
        with self.assertRaises(AccessError):
            YjsDoc.get_snapshot(self.company_b.id, 'rfp-proposal-101')
        with self.assertRaises(AccessError):
            YjsDoc.upsert_snapshot(
                company_id=self.company_b.id,
                doc_id='rfp-proposal-101',
                state_b64='SElKQUNL',
            )
        # CRITICAL-2: Read-only viewer CANNOT write Yjs snapshots even in their own tenant!
        group_viewer = self.env.ref('polo_core.group_polo_viewer')
        viewer_a = self.env['res.users'].sudo().with_context(no_reset_password=True).create({
            'name': 'Alpha Viewer',
            'login': 'alpha_yjs_viewer@bank.test',
            'company_id': self.company_a.id,
            'company_ids': [(6, 0, [self.company_a.id])],
            'groups_id': [(6, 0, [self.group_user.id, group_viewer.id])],
            'polo_role_code': 'read_only',
        })
        with self.assertRaises(AccessError):
            self.env['polo.yjs.document'].with_user(viewer_a).with_company(self.company_a).upsert_snapshot(
                company_id=self.company_a.id,
                doc_id='rfp-proposal-101',
                state_b64='VklFV0VS',
            )
        self.assertEqual(YjsDoc.get_snapshot(self.company_a.id, 'rfp-proposal-101').state_b64, 'BQYHCA==')

        # MEDIUM-4: Non-superuser Tenant A admin CANNOT create a user in Tenant B!
        with self.assertRaises(AccessError):
            self.env['res.users'].with_user(self.admin_a1).with_company(self.company_a).create({
                'name': 'Cross Tenant Intruder',
                'login': 'cross_tenant_intruder@bank.test',
                'company_id': self.company_b.id,
                'company_ids': [(6, 0, [self.company_b.id])],
            })

        # 2. polo.org.settings IP allowlist CIDR & OIDC role map validation
        self.env['polo.org.settings'].sudo().search([('company_id', '=', self.company_a.id)]).unlink()
        Settings = self.env['polo.org.settings'].with_user(self.admin_a1).with_company(self.company_a)

        with self.assertRaises(ValidationError):
            Settings.create({
                'company_id': self.company_a.id,
                'ip_allowlist_cidrs': '10.0.0.0/8, invalid-cidr/99',
            })

        with self.assertRaises(ValidationError):
            Settings.create({
                'company_id': self.company_a.id,
                'oidc_group_role_map_json': '["not", "a", "dict"]',
            })

        with self.assertRaises(ValidationError):
            Settings.create({
                'company_id': self.company_a.id,
                'session_idle_timeout_minutes': 0,
            })

        valid_settings = Settings.create({
            'company_id': self.company_a.id,
            'ip_allowlist_cidrs': '10.10.0.0/16, 192.168.50.1/32\n2001:db8:abcd::/48',
            'session_idle_timeout_minutes': 15,
            'session_absolute_timeout_hours': 8,
            'require_mfa_for_approvals': True,
            'scim_enabled': True,
            'oidc_group_role_map_json': json.dumps({
                'Bank-Presales-Admins': 'admin',
                'Bank-KAM-Team': 'kam',
            }),
        })
        pol = valid_settings.get_security_policy_dict()
        self.assertEqual(
            pol['ip_allowlist_cidrs'],
            ['10.10.0.0/16', '192.168.50.1/32', '2001:db8:abcd::/48'],
        )
        self.assertEqual(pol['session_idle_timeout_minutes'], 15)
        self.assertEqual(pol['session_absolute_timeout_hours'], 8)
        self.assertTrue(pol['require_mfa_for_approvals'])
        self.assertTrue(pol['scim_enabled'])
        self.assertEqual(pol['oidc_group_role_map']['Bank-KAM-Team'], 'kam')


@tagged('post_install', '-at_install', 'polo_core', 'bank_enterprise')
class TestBankEnterpriseS2SHttp(HttpCase):
    """End-to-end HTTP tests for all Bank Security S2S internal API endpoints (/polo/internal/v1/*)."""

    def _s2s_request(self, method, path, company_id=None, payload=None, query=''):
        from ..controllers.internal_api import sign_s2s_request

        secret = 'd' * 64
        body_bytes = (
            json.dumps(payload, separators=(',', ':')).encode('utf-8')
            if payload is not None
            else b''
        )
        ts = int(time.time())
        sig = sign_s2s_request(secret, ts, method, path, body_bytes)
        headers = {
            'X-Polo-S2S-Timestamp': str(ts),
            'X-Polo-S2S-Signature': sig,
        }
        if company_id is not None:
            headers['X-Polo-Company-Id'] = str(company_id)
        if payload is not None:
            headers['Content-Type'] = 'application/json'

        full_url = f'{path}?{query}' if query else path
        with patch.dict(os.environ, {'POLO_S2S_SECRET': secret}, clear=False):
            if method == 'GET':
                return self.url_open(full_url, headers=headers)
            return self.opener.request(
                method,
                f'{self.base_url()}{full_url}',
                data=body_bytes if body_bytes else None,
                headers=headers,
                timeout=15,
            )

    def test_01_s2s_security_policy_audit_bundle_siem_yjs_keys_scim_enrichment(self):
        """Exercise all 7 S2S endpoint groups end-to-end over real signed HTTP requests."""
        company_a = self.env['res.company'].sudo().create({'name': 'S2S HTTP Bank Alpha'})
        company_b = self.env['res.company'].sudo().create({'name': 'S2S HTTP Bank Beta'})
        group_user = self.env.ref('base.group_user')
        group_polo_admin = self.env.ref('polo_core.group_polo_admin')
        role_admin = self.env.ref('polo_core.role_admin')

        admin_a = self.env['res.users'].sudo().with_context(no_reset_password=True).create({
            'name': 'S2S Admin Alpha',
            'login': 's2s_admin_alpha@bank.test',
            'company_id': company_a.id,
            'company_ids': [(6, 0, [company_a.id])],
            'groups_id': [(6, 0, [group_user.id, group_polo_admin.id])],
            'polo_role_code': 'admin',
            'polo_rbac_role_ids': [(6, 0, [role_admin.id])],
        })

        # 1. GET /polo/internal/v1/security/policy
        self.env['polo.org.settings'].sudo().create({
            'company_id': company_a.id,
            'ip_allowlist_cidrs': '10.1.0.0/16, 172.16.0.0/12',
            'session_idle_timeout_minutes': 20,
            'session_absolute_timeout_hours': 10,
            'require_mfa_for_approvals': True,
            'scim_enabled': True,
            'oidc_group_role_map_json': json.dumps({'Corp-KAM': 'kam'}),
        })
        resp = self._s2s_request('GET', '/polo/internal/v1/security/policy', company_id=company_a.id)
        self.assertEqual(resp.status_code, 200)
        pol = resp.json()
        self.assertEqual(pol['ip_allowlist_cidrs'], ['10.1.0.0/16', '172.16.0.0/12'])
        self.assertEqual(pol['session_idle_timeout_minutes'], 20)
        self.assertEqual(pol['session_absolute_timeout_hours'], 10)
        self.assertTrue(pol['require_mfa_for_approvals'])
        self.assertTrue(pol['scim_enabled'])
        self.assertEqual(pol['oidc_group_role_map'], {'Corp-KAM': 'kam'})

        # 2. POST /polo/internal/v1/audit/export-bundle
        self.env['polo.audit.log'].sudo().record(
            company_a.id, admin_a.id, 'http.test.event', 'res.company', company_a.id, payload={'ok': True}
        )
        # MEDIUM-4: Missing actor_user_id or non-human actor_type MUST return 403 (never fallback to sudo)!
        resp_bundle_no_actor = self._s2s_request(
            'POST',
            '/polo/internal/v1/audit/export-bundle',
            company_id=company_a.id,
            payload={'limit': 500},
        )
        self.assertEqual(resp_bundle_no_actor.status_code, 403)
        resp_bundle_api = self._s2s_request(
            'POST',
            '/polo/internal/v1/audit/export-bundle',
            company_id=company_a.id,
            payload={'actor_user_id': admin_a.id, 'actor_type': 'api', 'limit': 500},
        )
        self.assertEqual(resp_bundle_api.status_code, 403)

        resp_bundle = self._s2s_request(
            'POST',
            '/polo/internal/v1/audit/export-bundle',
            company_id=company_a.id,
            payload={'actor_user_id': admin_a.id, 'limit': 500},
        )
        self.assertEqual(resp_bundle.status_code, 200)
        bundle = resp_bundle.json()
        self.assertTrue(bundle['valid'])
        self.assertGreaterEqual(bundle['entry_count'], 1)
        self.assertEqual(len(bundle['jsonl_sha256']), 64)
        self.assertEqual(len(bundle['bundle_signature_hmac_sha256']), 64)

        # 3. GET /polo/internal/v1/siem/sinks & POST /polo/internal/v1/siem/dispatch
        siem_hits = []

        class MiniSiem(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                n = int(self.headers.get('Content-Length', '0'))
                siem_hits.append(self.rfile.read(n))
                self.send_response(200)
                self.send_header('Content-Length', '2')
                self.end_headers()
                self.wfile.write(b'{}')

        srv = ThreadingHTTPServer(('127.0.0.1', 0), MiniSiem)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            self.env['polo.siem.sink'].sudo().create({
                'company_id': company_a.id,
                'name': 'HTTP Test Splunk',
                'sink_type': 'splunk_hec',
                'endpoint_url': f'http://127.0.0.1:{port}/hec',
                'min_severity': 'info',
            })
            resp_sinks = self._s2s_request('GET', '/polo/internal/v1/siem/sinks', company_id=company_a.id)
            self.assertEqual(resp_sinks.status_code, 200)
            self.assertEqual(resp_sinks.json()['count'], 1)

            with patch.dict(os.environ, {'POLO_SIEM_ALLOWED_HOSTS': f'127.0.0.1:{port}'}, clear=False):
                resp_disp = self._s2s_request(
                    'POST',
                    '/polo/internal/v1/siem/dispatch',
                    company_id=company_a.id,
                    payload={'event': {'action': 'api_key.mint', 'model_name': 'polo.api.key', 'res_id': 7}},
                )
            self.assertEqual(resp_disp.status_code, 200)
            self.assertEqual(resp_disp.json()['dispatched_count'], 1)
            self.assertEqual(len(siem_hits), 1)
        finally:
            srv.shutdown()
            srv.server_close()

        # 4. GET/POST /polo/internal/v1/yjs/snapshot
        resp_yjs_post = self._s2s_request(
            'POST',
            '/polo/internal/v1/yjs/snapshot',
            company_id=company_a.id,
            payload={'doc_id': 'bid-doc-42', 'state_b64': 'WUpTSTATE=', 'actor_user_id': admin_a.id},
        )
        self.assertEqual(resp_yjs_post.status_code, 200)
        self.assertEqual(resp_yjs_post.json()['state_b64'], 'WUpTSTATE=')

        resp_yjs_get = self._s2s_request(
            'GET', '/polo/internal/v1/yjs/snapshot', company_id=company_a.id, query='doc_id=bid-doc-42'
        )
        self.assertEqual(resp_yjs_get.status_code, 200)
        self.assertEqual(resp_yjs_get.json()['state_b64'], 'WUpTSTATE=')

        # Cross-tenant Yjs GET returns 404
        resp_yjs_b = self._s2s_request(
            'GET', '/polo/internal/v1/yjs/snapshot', company_id=company_b.id, query='doc_id=bid-doc-42'
        )
        self.assertEqual(resp_yjs_b.status_code, 404)

        # 5. GET /polo/internal/v1/tenant-keys & POST /polo/internal/v1/tenant-keys/rotate
        resp_rot = self._s2s_request(
            'POST',
            '/polo/internal/v1/tenant-keys/rotate',
            company_id=company_a.id,
            payload={'actor_user_id': admin_a.id, 'kek_provider': 'local_kek'},
        )
        self.assertEqual(resp_rot.status_code, 201)
        rot_data = resp_rot.json()
        self.assertEqual(rot_data['state'], 'active')
        self.assertNotIn('wrapped_dek_b64', rot_data)
        self.assertNotIn('raw_dek', rot_data)

        resp_keys = self._s2s_request('GET', '/polo/internal/v1/tenant-keys', company_id=company_a.id)
        self.assertEqual(resp_keys.status_code, 200)
        keys_data = resp_keys.json()
        self.assertEqual(keys_data['count'], 1)
        self.assertNotIn('wrapped_dek_b64', keys_data['data'][0])

        # 6. SCIM CRUD + MEDIUM-1 scim_enabled gate + instant deprovisioning revoking user API keys + WORM audit
        # MEDIUM-1: company_b has scim_enabled=False -> MUST return 403!
        resp_scim_disabled = self._s2s_request('GET', '/polo/internal/v1/scim/users', company_id=company_b.id)
        self.assertEqual(resp_scim_disabled.status_code, 403)

        resp_scim_create = self._s2s_request(
            'POST',
            '/polo/internal/v1/scim/users',
            company_id=company_a.id,
            payload={
                'userName': 'scim_leaver@bank.test',
                'displayName': 'SCIM Provisioned Admin',
                'externalId': 'idp-ext-9001',
                'polo_role_code': 'admin',
            },
        )
        self.assertEqual(resp_scim_create.status_code, 201, msg=resp_scim_create.text)
        scim_uid = resp_scim_create.json()['user_id']

        resp_scim_list = self._s2s_request('GET', '/polo/internal/v1/scim/users', company_id=company_a.id)
        self.assertEqual(resp_scim_list.status_code, 200)
        self.assertTrue(any(u['user_id'] == scim_uid for u in resp_scim_list.json()['Resources']))

        # Enable SCIM on company_b, then verify cross-tenant SCIM GET returns 404
        self.env['polo.org.settings'].sudo().create({
            'company_id': company_b.id,
            'scim_enabled': True,
        })
        resp_scim_cross = self._s2s_request('GET', f'/polo/internal/v1/scim/users/{scim_uid}', company_id=company_b.id)
        self.assertEqual(resp_scim_cross.status_code, 404)

        # Mint an API key owned by the SCIM user, then instant-deprovision via DELETE
        scim_user = self.env['res.users'].sudo().browse(scim_uid)
        minted = self.env['polo.api.key'].with_user(scim_user).with_company(company_a).mint_key(
            name='SCIM User Key',
            scopes=['mcp', 'read'],
            company_id=company_a.id,
        )
        key_rec = minted['record']
        self.assertFalse(key_rec.revoked_at)

        resp_scim_del = self._s2s_request('DELETE', f'/polo/internal/v1/scim/users/{scim_uid}', company_id=company_a.id)
        self.assertEqual(resp_scim_del.status_code, 200)
        del_body = resp_scim_del.json()
        self.assertTrue(del_body['deprovisioned'])
        self.assertFalse(del_body['active'])
        self.assertEqual(del_body['revoked_api_keys'], 1)

        scim_user.invalidate_recordset()
        key_rec.invalidate_recordset()
        self.assertFalse(scim_user.active)
        self.assertTrue(key_rec.revoked_at)

        # 7. Enrichment claim-next (FOR UPDATE SKIP LOCKED) & complete
        if 'polo.account.enrichment' in self.env:
            partner = self.env['res.partner'].sudo().create({
                'company_id': company_a.id,
                'is_company': True,
                'name': 'Enrich Target Corp',
                'website': 'https://enrich-target.example',
            })
            enr = self.env['polo.account.enrichment'].sudo().create({
                'company_id': company_a.id,
                'partner_id': partner.id,
                'provider': 'apollo',
                'source_trust': 'external',
                'confidence_bps': 0,
                'payload_json': json.dumps({'domain': 'enrich-target.example', 'status': 'queued'}),
            })
            resp_claim = self._s2s_request(
                'POST',
                '/polo/internal/v1/enrichment/claim-next',
                company_id=company_a.id,
                payload={'worker_id': 'go-worker-1'},
            )
            self.assertEqual(resp_claim.status_code, 200)
            claimed = resp_claim.json()
            self.assertTrue(claimed['claimed'])
            self.assertEqual(claimed['job']['id'], enr.id)
            self.assertEqual(claimed['job']['status'], 'running')

            # Second claim returns claimed=False because job is now running
            resp_claim2 = self._s2s_request(
                'POST',
                '/polo/internal/v1/enrichment/claim-next',
                company_id=company_a.id,
                payload={'worker_id': 'go-worker-2'},
            )
            self.assertEqual(resp_claim2.status_code, 200)
            self.assertFalse(resp_claim2.json()['claimed'])

            resp_done = self._s2s_request(
                'POST',
                f'/polo/internal/v1/enrichment/{enr.id}/complete',
                company_id=company_a.id,
                payload={
                    'status': 'completed',
                    'confidence_bps': 8800,
                    'payload': {'employees': 1250},
                },
            )
            self.assertEqual(resp_done.status_code, 200)
            self.assertEqual(resp_done.json()['status'], 'completed')
            self.assertEqual(resp_done.json()['confidence_bps'], 8800)



