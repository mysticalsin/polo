from psycopg2 import IntegrityError

from odoo.exceptions import ValidationError
from odoo.tests.common import TransactionCase, tagged
from odoo.tools import mute_logger


@tagged('post_install', '-at_install', 'polo')
class TestPoloComms(TransactionCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.company_a = cls.env['res.company'].create({'name': 'Polo Comms Corp A'})
        cls.company_b = cls.env['res.company'].create({'name': 'Polo Comms Corp B'})
        group_admin = cls.env.ref('polo_core.group_polo_admin')
        cls.admin_a = cls.env['res.users'].create({
            'name': 'Comms Admin A',
            'login': 'comms_admin_a@example.com',
            'company_id': cls.company_a.id,
            'company_ids': [(6, 0, [cls.company_a.id])],
            'groups_id': [(6, 0, [group_admin.id])],
        })
        cls.admin_b = cls.env['res.users'].create({
            'name': 'Comms Admin B',
            'login': 'comms_admin_b@example.com',
            'company_id': cls.company_b.id,
            'company_ids': [(6, 0, [cls.company_b.id])],
            'groups_id': [(6, 0, [group_admin.id])],
        })

    def test_integration_token_separate_delta_links(self):
        """Mail and calendar delta links live in separate columns so sync workers never clobber each other."""
        token = self.env['polo.integration.token'].with_user(self.admin_a).create({
            'company_id': self.company_a.id,
            'user_id': self.admin_a.id,
            'provider': 'microsoft_graph',
        })
        token.update_mail_delta_link('https://graph.microsoft.com/v1.0/me/messages/delta?$deltatoken=mail1')
        token.update_calendar_delta_link('https://graph.microsoft.com/v1.0/me/events/delta?$deltatoken=cal1')
        self.assertIn('mail1', token.mail_delta_link)
        self.assertIn('cal1', token.calendar_delta_link)

        # Updating mail delta must not affect calendar delta
        token.update_mail_delta_link('https://graph.microsoft.com/v1.0/me/messages/delta?$deltatoken=mail2')
        self.assertIn('mail2', token.mail_delta_link)
        self.assertIn('cal1', token.calendar_delta_link)

    def test_booking_page_slug_is_globally_unique(self):
        """Booking page slug must enforce global uniqueness across different companies."""
        self.env['polo.booking.page'].with_user(self.admin_a).create({
            'company_id': self.company_a.id,
            'name': 'Discovery Call A',
            'slug': 'global-unique-slot',
            'owner_id': self.admin_a.id,
            'duration_minutes': 30,
        })
        with self.assertRaises(IntegrityError), mute_logger('odoo.sql_db'):
            with self.env.cr.savepoint():
                self.env['polo.booking.page'].with_user(self.admin_b).create({
                    'company_id': self.company_b.id,
                    'name': 'Discovery Call B',
                    'slug': 'global-unique-slot',
                    'owner_id': self.admin_b.id,
                    'duration_minutes': 30,
                })

    def test_sms_idempotency_and_tcpa_opt_out(self):
        """SMS message_sid must be unique per company and TCPA opt-out must block outbound sends."""
        self.env['polo.sms.message'].with_user(self.admin_a).create({
            'company_id': self.company_a.id,
            'message_sid': 'SM_IDEMP_001',
            'direction': 'outbound',
            'from_number': '+15551230001',
            'to_number': '+15559990001',
            'body': 'Hello from Polo',
        })
        with self.assertRaises(IntegrityError), mute_logger('odoo.sql_db'):
            with self.env.cr.savepoint():
                self.env['polo.sms.message'].with_user(self.admin_a).create({
                    'company_id': self.company_a.id,
                    'message_sid': 'SM_IDEMP_001',
                    'direction': 'outbound',
                    'from_number': '+15551230001',
                    'to_number': '+15559990001',
                    'body': 'Duplicate webhook',
                })

        consent = self.env['polo.sms.consent'].with_user(self.admin_a).create({
            'company_id': self.company_a.id,
            'phone_e164': '+15559990002',
            'opted_in': True,
        })
        consent.action_opt_out(source='stop_keyword')
        self.assertFalse(consent.opted_in)

        with self.assertRaises(ValidationError):
            self.env['polo.sms.message'].with_user(self.admin_a).create({
                'company_id': self.company_a.id,
                'message_sid': 'SM_BLOCKED_002',
                'direction': 'outbound',
                'from_number': '+15551230001',
                'to_number': '+15559990002',
                'body': 'Should be blocked by TCPA',
            })

    def test_webhook_ssrf_guard_and_auto_disable_at_10_failures(self):
        """Webhook URLs must reject HTTP/private IPs and auto-disable at 10 consecutive failures."""
        with self.assertRaises(ValidationError):
            self.env['polo.webhook.subscription'].with_user(self.admin_a).create({
                'company_id': self.company_a.id,
                'name': 'Bad SSRF',
                'url': 'https://169.254.169.254/latest/meta-data',
            })

        sub = self.env['polo.webhook.subscription'].with_user(self.admin_a).create({
            'company_id': self.company_a.id,
            'name': 'Partner Hook',
            'url': 'https://hooks.partner.example.com/polo',
            'events_json': ['opportunity.stage_changed'],
        })
        for attempt in range(1, 10):
            sub.record_delivery_result('opportunity.stage_changed', False, status_code=500, attempt=attempt)
            self.assertTrue(sub.enabled)
            self.assertFalse(sub.auto_disabled_at)

        sub.record_delivery_result('opportunity.stage_changed', False, status_code=500, attempt=10)
        self.assertFalse(sub.enabled)
        self.assertTrue(sub.auto_disabled_at)
        self.assertEqual(sub.consecutive_failures, 10)

    def test_workflow_real_actions_send_email_and_update_field(self):
        """Workflow execution must really update fields, queue real mail.mail, and emit run logs."""
        partner = self.env['res.partner'].create({
            'name': 'Workflow Target Co',
            'is_company': True,
            'company_id': self.company_a.id,
        })
        wf = self.env['polo.workflow'].with_user(self.admin_a).create({
            'company_id': self.company_a.id,
            'name': 'Bid Escalation Workflow',
            'trigger_kind': 'manual',
        })
        self.env['polo.workflow.action'].with_user(self.admin_a).create([
            {
                'company_id': self.company_a.id,
                'workflow_id': wf.id,
                'sequence': 10,
                'action_type': 'update_field',
                'config_json': {'field_name': 'comment', 'value': 'Escalated by workflow'},
            },
            {
                'company_id': self.company_a.id,
                'workflow_id': wf.id,
                'sequence': 20,
                'action_type': 'send_email',
                'config_json': {
                    'email_to': 'bidmgr@example.com',
                    'subject': 'Escalation Notice',
                    'body_html': '<p>Action required</p>',
                },
            },
        ])
        run = wf.execute(trigger_record=partner)
        self.assertEqual(run.status, 'completed')
        self.assertIn('Escalated by workflow', str(partner.comment or ''))
        queued_mail = self.env['mail.mail'].sudo().search([
            ('email_to', '=', 'bidmgr@example.com'),
            ('subject', '=', 'Escalation Notice'),
        ])
        self.assertTrue(queued_mail)
        self.assertEqual(wf.run_count, 1)

    def test_activity_attendee_gdpr_erasure_and_isolation(self):
        """polo.activity.attendee enforces multi-company isolation and is scrubbed by GDPR Art. 17 erasure."""
        attendee_a = self.env['polo.activity.attendee'].with_user(self.admin_a).create({
            'company_id': self.company_a.id,
            'email': 'attendee.a@prospect.example',
            'email_enc': 'enc:v1:ciphertext',
            'email_hash': 'a' * 64,
            'response_status': 'accepted',
        })
        # Multi-company rule blocks Tenant B from seeing Tenant A's attendee
        visible_to_b = self.env['polo.activity.attendee'].with_user(self.admin_b).search([
            ('id', '=', attendee_a.id),
        ])
        self.assertFalse(visible_to_b)

        # GDPR erasure scrubs email, email_enc, email_hash and marks gdpr_erased=True & active=False
        log = (
            self.env['polo.gdpr.erasure.log']
            .with_user(self.admin_a)
            .with_company(self.company_a)
            .action_execute_erasure(email='attendee.a@prospect.example', reason='DSAR-ATTENDEE')
        )
        self.assertGreaterEqual(log.total_records_erased, 1)
        attendee_a.invalidate_recordset()
        self.assertFalse(attendee_a.email)
        self.assertFalse(attendee_a.email_enc)
        self.assertFalse(attendee_a.email_hash)
        self.assertTrue(attendee_a.gdpr_erased)
        self.assertFalse(attendee_a.active)

    def test_zapier_app_ssrf_guard_and_multi_company_isolation(self):
        """polo.zapier.app enforces HTTPS SSRF protection and strict multi-company isolation."""
        with self.assertRaises(ValidationError):
            self.env['polo.zapier.app'].with_user(self.admin_a).create({
                'company_id': self.company_a.id,
                'name': 'Bad SSRF Zapier App',
                'webhook_url': 'http://127.0.0.1:8080/hook',
            })

        app_a = self.env['polo.zapier.app'].with_user(self.admin_a).create({
            'company_id': self.company_a.id,
            'name': 'Polo Zapier Prod',
            'client_id': 'zap-client-001',
            'status': 'active',
            'webhook_url': 'https://hooks.zapier.com/hooks/catch/12345/abcdef/',
        })
        visible_to_b = self.env['polo.zapier.app'].with_user(self.admin_b).search([
            ('id', '=', app_a.id),
        ])
        self.assertFalse(visible_to_b)

