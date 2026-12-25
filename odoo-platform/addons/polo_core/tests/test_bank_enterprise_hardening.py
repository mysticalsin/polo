# -*- coding: utf-8 -*-
from datetime import datetime
import hashlib
import json
import os
from unittest.mock import patch

from psycopg2 import DatabaseError

from odoo.exceptions import AccessError, ValidationError
from odoo.tests import TransactionCase, tagged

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

