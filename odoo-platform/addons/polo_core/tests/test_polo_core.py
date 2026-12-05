# -*- coding: utf-8 -*-
import json
import time

from psycopg2 import DatabaseError

from odoo.exceptions import AccessError, ValidationError
from odoo.tests import TransactionCase, tagged

from ..controllers.internal_api import sign_s2s_request, verify_s2s_signature
from ..models.fields_ext import micros_to_decimal, micros_to_monetary, monetary_to_micros
from ..models.polo_rbac import CANONICAL_PERMISSION_KEYS


@tagged('post_install', '-at_install', 'polo_core')
class TestPoloCore(TransactionCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.company_a = cls.env['res.company'].create({'name': 'Polo Tenant A'})
        cls.company_b = cls.env['res.company'].create({'name': 'Polo Tenant B'})

        cls.group_admin = cls.env.ref('polo_core.group_polo_admin')
        cls.group_user = cls.env.ref('polo_core.group_polo_user')
        cls.group_viewer = cls.env.ref('polo_core.group_polo_viewer')

        cls.admin_a = cls.env['res.users'].with_context(no_reset_password=True).create({
            'name': 'Admin A',
            'login': 'admin_a@polo.test',
            'company_id': cls.company_a.id,
            'company_ids': [(6, 0, [cls.company_a.id])],
            'groups_id': [(6, 0, [cls.env.ref('base.group_user').id, cls.group_admin.id])],
            'polo_role_code': 'admin',
            'polo_rbac_role_ids': [(6, 0, [cls.env.ref('polo_core.role_admin').id])],
        })
        cls.sdr_a = cls.env['res.users'].with_context(no_reset_password=True).create({
            'name': 'SDR A',
            'login': 'sdr_a@polo.test',
            'company_id': cls.company_a.id,
            'company_ids': [(6, 0, [cls.company_a.id])],
            'groups_id': [(6, 0, [cls.env.ref('base.group_user').id, cls.group_user.id])],
            'polo_role_code': 'sdr',
            'polo_rbac_role_ids': [(6, 0, [cls.env.ref('polo_core.role_sdr').id])],
        })
        cls.admin_b = cls.env['res.users'].with_context(no_reset_password=True).create({
            'name': 'Admin B',
            'login': 'admin_b@polo.test',
            'company_id': cls.company_b.id,
            'company_ids': [(6, 0, [cls.company_b.id])],
            'groups_id': [(6, 0, [cls.env.ref('base.group_user').id, cls.group_admin.id])],
            'polo_role_code': 'admin',
            'polo_rbac_role_ids': [(6, 0, [cls.env.ref('polo_core.role_admin').id])],
        })

    def test_01_rbac_seed_53_perms_15_roles_no_collision(self):
        """Verify exact 53 permissions, 15 clean roles (incl. GAM), Read-Only has no audit-log:read, and no case collision."""
        perms = self.env['polo.rbac.permission'].search([])
        self.assertEqual(len(perms), 53)
        self.assertEqual(set(perms.mapped('key')), set(CANONICAL_PERMISSION_KEYS))

        system_roles = self.env['polo.rbac.role'].search([('is_system', '=', True)])
        self.assertEqual(len(system_roles), 15)

        gam_role = self.env['polo.rbac.role'].resolve_role_by_name('GAM')
        self.assertEqual(gam_role.code, 'gam')
        self.assertEqual(gam_role.name, 'Global Account Manager')
        gam_keys = set(gam_role.permission_ids.mapped('key'))
        for expected in (
            'accounts:write',
            'companies:write',
            'contacts:write',
            'opportunities:write',
            'bid-scores:write',
            'proposals:write',
            'kam:write',
            'reports:write',
            'workflows:write',
            'activities:write',
            'tasks:write',
            'leads:write',
        ):
            self.assertIn(expected, gam_keys)
        self.assertNotIn('integrations:write', gam_keys)

        group_gam = self.env.ref('polo_core.group_polo_gam')
        group_kam = self.env.ref('polo_core.group_polo_kam')
        group_mgr = self.env.ref('polo_core.group_polo_manager')
        self.assertIn(group_kam, group_gam.implied_ids)
        self.assertIn(group_gam, group_mgr.implied_ids)

        read_only = self.env['polo.rbac.role'].resolve_role_by_name('Read-only')
        self.assertEqual(read_only.name, 'Read-Only')
        ro_keys = set(read_only.permission_ids.mapped('key'))
        self.assertNotIn('audit-log:read', ro_keys)
        self.assertFalse(any(k.endswith(':write') for k in ro_keys))

        # Non-admin roles must NOT hold integrations:write (SEC-01)
        for code in ('sdr', 'sales', 'sales_manager', 'account_executive', 'customer_success', 'gam'):
            role = self.env['polo.rbac.role'].search([('code', '=', code)], limit=1)
            self.assertNotIn('integrations:write', role.permission_ids.mapped('key'))

        # Case-colliding role creation must fail
        with self.assertRaises(ValidationError):
            self.env['polo.rbac.role'].create({
                'name': 'read-only',
                'code': 'dup_readonly',
                'company_id': self.company_a.id,
            })

    def test_02_audit_log_db_immutability_trigger(self):
        """Verify polo.audit.log blocks both ORM and raw SQL UPDATE/DELETE via PG trigger."""
        entry = self.env['polo.audit.log'].record(
            company_id=self.company_a.id,
            actor_user_id=self.admin_a.id,
            action='test.created',
            model_name='res.company',
            res_id=self.company_a.id,
            legacy_uuid=self.company_a.legacy_uuid,
            payload={'ok': True},
        )
        self.assertTrue(entry.id)

        with self.assertRaises(AccessError):
            entry.write({'action': 'tampered'})
        with self.assertRaises(AccessError):
            entry.unlink()

        # Verify PostgreSQL BEFORE UPDATE / DELETE trigger enforces immutability even on raw SQL
        with self.assertRaises(DatabaseError), self.env.cr.savepoint():
            self.env.cr.execute(
                "UPDATE polo_audit_log SET action = 'hacked' WHERE id = %s",
                (entry.id,),
            )
        with self.assertRaises(DatabaseError), self.env.cr.savepoint():
            self.env.cr.execute(
                'DELETE FROM polo_audit_log WHERE id = %s',
                (entry.id,),
            )

    def test_03_api_key_sec01_privilege_escalation_and_kam_scope(self):
        """SEC-01: Non-admins & API actors cannot mint keys; Admin humans CAN mint 'kam' scope."""
        # Non-admin SDR blocked from minting admin scopes
        with self.assertRaises(AccessError):
            self.env['polo.api.key'].with_user(self.sdr_a).with_company(self.company_a).mint_key(
                name='Escalation Attempt',
                scopes=['settings:write', 'users:write', 'audit-log:read'],
            )

        # Admin acting via API key context blocked (human-actor gate)
        with self.assertRaises(AccessError):
            (
                self.env['polo.api.key']
                .with_user(self.admin_a)
                .with_company(self.company_a)
                .with_context(polo_actor_type='api', polo_api_key_id='key-123')
                .mint_key(name='Bot Self-Mint', scopes=['mcp', 'read'])
            )

        # Human Admin CAN mint key with 'kam' scope
        minted = (
            self.env['polo.api.key']
            .with_user(self.admin_a)
            .with_company(self.company_a)
            .mint_key(name='KAM Staging Agent', scopes=['mcp', 'read', 'kam'])
        )
        self.assertTrue(minted['raw_key'].startswith('polo_live_'))
        self.assertIn('kam', minted['scopes'])

        verified = self.env['polo.api.key'].verify_key(minted['raw_key'])
        self.assertIsNotNone(verified)
        self.assertEqual(verified['company_id'], self.company_a.id)
        self.assertIn('kam', verified['scopes'])

        # Revoke invalidates verification
        minted['record'].with_user(self.admin_a).action_revoke()
        self.assertIsNone(self.env['polo.api.key'].verify_key(minted['raw_key']))

    def test_04_multi_company_isolation(self):
        """Verify multi-company ir.rule isolates Tenant A records from Tenant B users."""
        territory_a = (
            self.env['polo.territory']
            .with_user(self.admin_a)
            .with_company(self.company_a)
            .create({'name': 'EMEA North', 'owner_id': self.admin_a.id})
        )
        visible_to_b = (
            self.env['polo.territory']
            .with_user(self.admin_b)
            .with_company(self.company_b)
            .search([('id', '=', territory_a.id)])
        )
        self.assertFalse(visible_to_b)

    def test_05_gdpr_art17_erasure_anonymizes_and_clears_pii(self):
        """Verify GDPR erasure scrubs active & soft-deleted contacts and rejects non-admin/API callers."""
        contact = self.env['res.partner'].sudo().create({
            'name': 'Jane Doe',
            'is_company': False,
            'company_id': self.company_a.id,
            'email': 'jane.doe@example.com',
            'phone': '+33123456789',
            'active': False,  # Already soft-deleted: erasure MUST still reach it!
        })

        # Non-admin blocked
        with self.assertRaises(AccessError):
            self.env['polo.gdpr.erasure.log'].with_user(self.sdr_a).action_execute_erasure(
                email='jane.doe@example.com'
            )

        # Admin human executes erasure
        log = (
            self.env['polo.gdpr.erasure.log']
            .with_user(self.admin_a)
            .with_company(self.company_a)
            .action_execute_erasure(email='Jane.Doe@example.com', reason='DSAR-42')
        )
        self.assertGreaterEqual(log.total_records_erased, 1)
        counts = json.loads(log.affected_counts_json)
        self.assertEqual(counts['res.partner'], 1)

        contact.invalidate_recordset()
        self.assertFalse(contact.email)
        self.assertFalse(contact.phone)
        self.assertEqual(contact.name, 'Redacted (GDPR Art. 17)')

    def test_06_s2s_hmac_fail_closed_and_micros_precision(self):
        """Verify S2S HMAC fails closed on weak/missing secrets and Decimal micros have zero float drift."""
        ts = int(time.time())
        secret = 'a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0'
        body = b'{"action":"ping"}'
        sig = sign_s2s_request(secret, ts, 'POST', '/polo/internal/v1/audit', body)

        ok, status, _ = verify_s2s_signature(secret, str(ts), sig, 'POST', '/polo/internal/v1/audit', body, now_ts=ts)
        self.assertTrue(ok)
        self.assertEqual(status, 200)

        # Fail closed on weak / all-zero secret
        ok_zero, status_zero, _ = verify_s2s_signature('0' * 64, str(ts), sig, 'POST', '/polo/internal/v1/audit', body, now_ts=ts)
        self.assertFalse(ok_zero)
        self.assertEqual(status_zero, 503)

        # Stale timestamp rejected
        ok_stale, status_stale, _ = verify_s2s_signature(secret, str(ts - 600), sig, 'POST', '/polo/internal/v1/audit', body, now_ts=ts)
        self.assertFalse(ok_stale)
        self.assertEqual(status_stale, 401)

        # Exact 64-bit micros > 2^31 ($5,000,000.25)
        micros = 5_000_000_250_000
        self.assertEqual(str(micros_to_decimal(micros)), '5000000.25')
        self.assertEqual(monetary_to_micros(micros_to_monetary(micros)), micros)

    def test_07_cross_tenant_gdpr_erasure_and_api_key_mint_blocked(self):
        """Regression (BLOCKER 1): Admin in Company A MUST NOT erase, export, or mint keys for Company B."""
        victim_b = self.env['res.partner'].sudo().create({
            'name': 'Tenant B Confidential Contact',
            'is_company': False,
            'company_id': self.company_b.id,
            'email': 'victim.b@tenantb.test',
            'phone': '+33987654321',
            'active': True,
        })

        # Admin A (belongs ONLY to Company A) attempts cross-tenant GDPR erasure on Company B
        with self.assertRaises(AccessError):
            (
                self.env['polo.gdpr.erasure.log']
                .with_user(self.admin_a)
                .with_company(self.company_a)
                .action_execute_erasure(
                    email='victim.b@tenantb.test',
                    reason='Cross-tenant IDOR attempt',
                    company_id=self.company_b.id,
                )
            )

        # Company B contact MUST remain completely untouched
        victim_b.invalidate_recordset()
        self.assertEqual(victim_b.name, 'Tenant B Confidential Contact')
        self.assertEqual(victim_b.email, 'victim.b@tenantb.test')
        self.assertEqual(victim_b.phone, '+33987654321')
        self.assertTrue(victim_b.active)

        # No erasure log created for Company B
        erasure_logs_b = self.env['polo.gdpr.erasure.log'].sudo().search([
            ('company_id', '=', self.company_b.id),
        ])
        self.assertFalse(erasure_logs_b)

        # Admin A MUST also be blocked from cross-tenant GDPR export and API key minting
        with self.assertRaises(AccessError):
            (
                self.env['polo.gdpr.export']
                .with_user(self.admin_a)
                .with_company(self.company_a)
                .request_export(company_id=self.company_b.id)
            )
        with self.assertRaises(AccessError):
            (
                self.env['polo.api.key']
                .with_user(self.admin_a)
                .with_company(self.company_a)
                .mint_key(
                    name='Cross-Tenant Key Attempt',
                    scopes=['mcp', 'read'],
                    company_id=self.company_b.id,
                )
            )

