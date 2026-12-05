from datetime import timedelta

from odoo import fields
from odoo.exceptions import AccessError, ValidationError
from odoo.tests.common import TransactionCase, tagged


@tagged('post_install', '-at_install', 'polo')
class TestPoloSerum(TransactionCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.company = cls.env['res.company'].create({'name': 'Polo SERUM Corp'})
        group_admin = cls.env.ref('polo_core.group_polo_admin')
        cls.admin_user = cls.env['res.users'].create({
            'name': 'SERUM Admin',
            'login': 'serum_admin@example.com',
            'company_id': cls.company.id,
            'company_ids': [(6, 0, [cls.company.id])],
            'groups_id': [(6, 0, [group_admin.id])],
        })

    def _publish_policy(self, config_key, config_dict, env='production', policy_name='default'):
        cfg = self.env['polo.serum.config.version'].with_user(self.admin_user).create({
            'company_id': self.company.id,
            'environment': env,
            'config_key': config_key,
            'policy_name': policy_name,
            'config_json': config_dict,
        })
        cfg.action_approve()
        cfg.action_publish()
        return cfg

    def test_secret_leak_guard_blocks_raw_secrets_and_allows_secret_refs(self):
        """ORM create/write must block sk-ant-..., Bearer tokens, raw api_key/password/PEM keys, while allowing secretRef."""
        bad_payloads = [
            {'provider': 'anthropic', 'keyValue': 'sk-ant-api03-1234567890abcdef'},
            {'authHeader': 'Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig'},
            {'api_key': 'not-allowed-key-name'},
            {'dbPassword': 'super-secret-value'},
            {'certificate': '-----BEGIN RSA PRIVATE KEY-----\nMIIE...'},
        ]
        for payload in bad_payloads:
            with self.assertRaises(ValidationError):
                self.env['polo.serum.config.version'].with_user(self.admin_user).create({
                    'company_id': self.company.id,
                    'environment': 'production',
                    'config_key': 'model_router',
                    'config_json': payload,
                })

        # Safe secretRef pointer must succeed
        valid = self.env['polo.serum.config.version'].with_user(self.admin_user).create({
            'company_id': self.company.id,
            'environment': 'production',
            'config_key': 'model_router',
            'config_json': {
                'enabled': True,
                'secretRefs': ['kv://polo/anthropic-prod'],
                'defaultProvider': 'claude',
            },
        })
        self.assertEqual(len(valid.checksum_sha256), 64)

    def test_adr0003_agent_policy_propose_only_and_approval_gate(self):
        """Agent policy must deny when approval_confirmed=False or autonomy='write'/'autonomous', and allow propose_only with approval."""
        # Deny when autonomy is write-capable even if approval_confirmed=True
        self._publish_policy('agents', {
            'enabled': True,
            'humanApprovalRequired': True,
            'autonomy': 'write',
            'allowedAgentIds': ['rfp-compliance-fill'],
            'maxConcurrentRuns': 3,
        })
        decision_write = self.env['polo.serum.config.version'].evaluate_agent_policy(
            self.company.id, 'production', 'rfp-compliance-fill', True, active_runs=0
        )
        self.assertFalse(decision_write['allowed'])
        self.assertEqual(decision_write['status'], 'denied')

        # Publish safe propose_only policy
        self._publish_policy('agents', {
            'enabled': True,
            'humanApprovalRequired': True,
            'autonomy': 'propose_only',
            'allowedAgentIds': ['rfp-compliance-fill'],
            'maxConcurrentRuns': 2,
        })
        # Deny when approval_confirmed=False
        decision_unapproved = self.env['polo.serum.config.version'].evaluate_agent_policy(
            self.company.id, 'production', 'rfp-compliance-fill', False, active_runs=0
        )
        self.assertFalse(decision_unapproved['allowed'])
        self.assertEqual(decision_unapproved['status'], 'denied')

        # Deny when concurrency exhausted
        decision_cap = self.env['polo.serum.config.version'].evaluate_agent_policy(
            self.company.id, 'production', 'rfp-compliance-fill', True, active_runs=2
        )
        self.assertFalse(decision_cap['allowed'])

        # Allow when approved, propose_only, allowlisted, and under concurrency cap
        decision_ok = self.env['polo.serum.config.version'].evaluate_agent_policy(
            self.company.id, 'production', 'rfp-compliance-fill', True, active_runs=1
        )
        self.assertTrue(decision_ok['allowed'])
        self.assertEqual(decision_ok['status'], 'allowed')

    def test_tool_policy_respects_dry_run_and_sales_toolkits_list_read(self):
        """Tool policy must NOT hardcode dry_run=True and must classify sales_toolkits_list as read."""
        self._publish_policy('tools', {
            'enabled': True,
            'registryMode': 'explicit_allowlist',
            'allowedTools': ['sales_toolkits_list', 'leads.create'],
            'allowWriteTools': True,
            'requireDryRunForWriteTools': True,
        })

        # sales_toolkits_list is read -> allowed even with dry_run=False!
        read_decision = self.env['polo.serum.config.version'].evaluate_tool_policy(
            self.company.id, 'production', 'sales_toolkits_list', dry_run=False
        )
        self.assertTrue(read_decision['allowed'])
        self.assertEqual(read_decision['scope'], 'read')

        # leads.create is write -> DENIED when dry_run=False (proving dry_run is never hardcoded True)
        write_no_dry = self.env['polo.serum.config.version'].evaluate_tool_policy(
            self.company.id, 'production', 'leads.create', dry_run=False
        )
        self.assertFalse(write_no_dry['allowed'])
        self.assertEqual(write_no_dry['scope'], 'write')

        # leads.create allowed when dry_run=True
        write_dry = self.env['polo.serum.config.version'].evaluate_tool_policy(
            self.company.id, 'production', 'leads.create', dry_run=True
        )
        self.assertTrue(write_dry['allowed'])

    def test_connector_policy_requires_fresh_connection_test(self):
        """Connector policy must fail-closed when no passing test exists within 30 days."""
        self._publish_policy(
            'connectors',
            {
                'enabled': True,
                'secretRefs': ['kv://polo/sillage-prod'],
                'requireConnectionTest': True,
                'connectorMode': 'read_only',
            },
            policy_name='sillage',
        )
        denied = self.env['polo.serum.config.version'].evaluate_connector_policy(
            self.company.id, 'production', 'sillage'
        )
        self.assertFalse(denied['allowed'])

        # Record a passing connection test
        self.env['polo.serum.connector.test'].with_user(self.admin_user).create({
            'company_id': self.company.id,
            'connector_key': 'sillage',
            'environment': 'production',
            'passed': True,
            'latency_ms': 142,
            'summary': '200 OK',
        })
        allowed = self.env['polo.serum.config.version'].evaluate_connector_policy(
            self.company.id, 'production', 'sillage'
        )
        self.assertTrue(allowed['allowed'])

    def test_ai_invocation_90_day_retention_purge_and_immutability(self):
        """EU AI Act Art. 50 ledger scrubs PII, blocks edits/deletes, and purges >90d rows via cron."""
        now = fields.Datetime.now()
        old_inv = self.env['polo.ai.invocation'].sudo().create({
            'company_id': self.company.id,
            'provider': 'claude',
            'model_name': 'claude-3-7-sonnet',
            'feature_key': 'rfp.extract',
            'prompt_sha256': 'a' * 64,
            'prompt_preview_scrubbed': 'Contact alice@acme.com for RFP review',
            'tokens_in': 500,
            'tokens_out': 200,
            'cost_micros': 15_000,
            'invoked_at': now - timedelta(days=95),
        })
        recent_inv = self.env['polo.ai.invocation'].sudo().create({
            'company_id': self.company.id,
            'provider': 'claude',
            'model_name': 'claude-3-7-sonnet',
            'feature_key': 'rfp.extract',
            'prompt_sha256': 'b' * 64,
            'prompt_preview_scrubbed': 'Safe summary prompt',
            'invoked_at': now - timedelta(days=10),
        })

        self.assertIn('[EMAIL_REDACTED]', old_inv.prompt_preview_scrubbed)
        self.assertNotIn('alice@acme.com', old_inv.prompt_preview_scrubbed)

        with self.assertRaises(AccessError):
            recent_inv.write({'status': 'error'})
        with self.assertRaises(AccessError):
            recent_inv.unlink()

        purged = self.env['polo.ai.invocation'].cron_purge_expired_invocations(90)
        self.assertGreaterEqual(purged, 1)
        self.assertFalse(old_inv.exists())
        self.assertTrue(recent_inv.exists())

    def test_stuck_crew_run_reaper_skips_awaiting_approval(self):
        """Stuck-run reaper must fail stale running runs without touching awaiting_approval runs."""
        crew = self.env['polo.crew'].with_user(self.admin_user).create({
            'company_id': self.company.id,
            'name': 'Bid Analysis Crew',
        })
        stale_time = fields.Datetime.now() - timedelta(minutes=45)
        stuck_run = self.env['polo.crew.run'].with_user(self.admin_user).create({
            'company_id': self.company.id,
            'crew_id': crew.id,
            'status': 'running',
            'started_at': stale_time,
            'heartbeat_at': stale_time,
        })
        waiting_run = self.env['polo.crew.run'].with_user(self.admin_user).create({
            'company_id': self.company.id,
            'crew_id': crew.id,
            'status': 'awaiting_approval',
            'started_at': stale_time,
            'heartbeat_at': stale_time,
        })
        reaped = self.env['polo.crew.run'].cron_reap_stuck_runs(30)
        self.assertEqual(reaped, 1)
        self.assertEqual(stuck_run.status, 'failed')
        self.assertEqual(waiting_run.status, 'awaiting_approval')

    def test_ai_assistant_feedback_validation_and_isolation(self):
        """polo.ai.assistant.feedback validates ratings, links to sessions, and isolates tenants."""
        session = self.env['polo.ai.assistant.session'].with_user(self.admin_user).create({
            'company_id': self.company.id,
            'user_id': self.admin_user.id,
            'kind': 'BID_DEFENSE',
            'prompt': 'Summarize key sovereign cloud risks',
            'response': 'Key risks: data residency, key custody, SLA penalties.',
        })
        with self.assertRaises(ValidationError):
            self.env['polo.ai.assistant.feedback'].with_user(self.admin_user).create({
                'company_id': self.company.id,
                'session_id': session.id,
                'user_id': self.admin_user.id,
                'rating': 99,
                'action_type': 'thumbs_up',
            })

        fb = self.env['polo.ai.assistant.feedback'].with_user(self.admin_user).create({
            'company_id': self.company.id,
            'session_id': session.id,
            'user_id': self.admin_user.id,
            'rating': 5,
            'action_type': 'accepted',
            'comment': 'Concise and accurate.',
        })
        self.assertEqual(fb.session_id.id, session.id)
        self.assertIn(fb.id, session.feedback_ids.ids)

        other_company = self.env['res.company'].create({'name': 'Other SERUM Tenant'})
        other_admin = self.env['res.users'].create({
            'name': 'Other SERUM Admin',
            'login': 'other_serum_admin@example.com',
            'company_id': other_company.id,
            'company_ids': [(6, 0, [other_company.id])],
            'groups_id': [(6, 0, [self.env.ref('polo_core.group_polo_admin').id])],
        })
        visible_to_other = self.env['polo.ai.assistant.feedback'].with_user(other_admin).search([
            ('id', '=', fb.id),
        ])
        self.assertFalse(visible_to_other)

