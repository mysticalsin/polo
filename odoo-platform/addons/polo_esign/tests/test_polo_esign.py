from datetime import timedelta
import os
from unittest.mock import patch

from odoo import fields
from odoo.exceptions import AccessError, ValidationError
from odoo.tests.common import TransactionCase, tagged


@tagged('post_install', '-at_install', 'polo')
class TestPoloEsign(TransactionCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.company = cls.env['res.company'].create({'name': 'Polo E-Sign Corp'})
        group_internal = cls.env.ref('base.group_user')
        group_user = cls.env.ref('polo_core.group_polo_user')
        cls.user = cls.env['res.users'].create({
            'name': 'Legal Ops',
            'login': 'esign_legal@example.com',
            'company_id': cls.company.id,
            'company_ids': [(6, 0, [cls.company.id])],
            'groups_id': [(6, 0, [group_internal.id, group_user.id])],
        })
        cls.partner = cls.env['res.partner'].create({
            'name': 'Client Corp',
            'is_company': True,
            'company_id': cls.company.id,
        })

    def test_template_version_immutability_and_safe_rendering(self):
        """Published template versions must be immutable and safely HTML-escape variables."""
        tpl = self.env['polo.document.template'].with_user(self.user).create({
            'company_id': self.company.id,
            'name': 'Standard MSA',
            'category': 'msa',
            'body_html': '<p>Master Services Agreement for {{client_name}}</p>',
            'variables_json': {'client_name': 'Default Co'},
        })
        v1 = tpl.action_publish_version()
        self.assertEqual(v1.version_number, 1)
        self.assertEqual(tpl.active_version_id, v1)

        # Immutable snapshot blocks write & unlink
        with self.assertRaises(AccessError):
            v1.write({'body_html': '<p>Tampered</p>'})
        with self.assertRaises(AccessError):
            v1.unlink()

        rendered = tpl.render_body({'client_name': '<script>alert(1)</script>'})
        self.assertNotIn('<script>', rendered)
        self.assertIn('&lt;script&gt;', rendered)

    def test_docusign_host_never_hardcoded_to_sandbox(self):
        """DocuSign requests must require explicit ir.config_parameter or env host instead of hardcoded sandbox."""
        self.env['ir.config_parameter'].sudo().set_param('polo_esign.docusign_auth_host', '')
        with patch.dict(os.environ, {'DOCUSIGN_AUTH_HOST': ''}, clear=False):
            req = self.env['polo.signature.request'].with_user(self.user).create({
                'company_id': self.company.id,
                'name': 'DocuSign MSA',
                'partner_id': self.partner.id,
                'provider': 'docusign',
            })
            self.assertFalse(req.docusign_auth_host)
            self.env['polo.signature.signer'].with_user(self.user).create({
                'company_id': self.company.id,
                'request_id': req.id,
                'name': 'Jane Signer',
                'email': 'jane@client.example.com',
            })
            with self.assertRaises(ValidationError):
                req.action_send()

            # Setting production config parameter succeeds
            req.write({'docusign_auth_host': 'account.docusign.com'})
            token = req.action_send()
            self.assertTrue(token)
            self.assertEqual(req.status, 'sent')

    def test_signature_lifecycle_immutable_events_and_3day_reminder_cron(self):
        """Sending creates hashed token + immutable events; 3d+ pending envelopes get real mail.mail reminders."""
        req = self.env['polo.signature.request'].with_user(self.user).create({
            'company_id': self.company.id,
            'name': 'SOW Q1',
            'partner_id': self.partner.id,
            'provider': 'internal',
        })
        signer = self.env['polo.signature.signer'].with_user(self.user).create({
            'company_id': self.company.id,
            'request_id': req.id,
            'name': 'Bob Exec',
            'email': 'bob@client.example.com',
            'sign_order': 1,
        })
        raw_token = req.action_send()
        self.assertTrue(raw_token)
        self.assertEqual(len(req.public_token_hash), 64)
        self.assertEqual(len(req.event_ids), 1)

        # Immutable signature event cannot be modified or deleted
        with self.assertRaises(AccessError):
            req.event_ids[0].write({'event_type': 'voided'})
        with self.assertRaises(AccessError):
            req.event_ids[0].unlink()

        # Backdate sent_at to 4 days ago and verify reminder cron creates real mail.mail
        req.sudo().write({'sent_at': fields.Datetime.now() - timedelta(days=4)})
        reminded = self.env['polo.signature.request'].cron_send_signature_reminders(3)
        self.assertGreaterEqual(reminded, 1)
        self.assertEqual(req.reminder_count, 1)
        reminder_mail = self.env['mail.mail'].sudo().search([
            ('email_to', '=', 'bob@client.example.com'),
            ('subject', 'ilike', 'Reminder: Signature Pending'),
        ])
        self.assertTrue(reminder_mail)

        # Complete signature
        req.record_signer_signature(signer, ip_address='203.0.113.10')
        self.assertEqual(signer.status, 'signed')
        self.assertEqual(req.status, 'signed')
        self.assertTrue(req.completed_at)
