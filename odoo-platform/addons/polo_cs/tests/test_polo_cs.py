from datetime import timedelta
import os
from unittest.mock import patch

from odoo import fields
from odoo.exceptions import ValidationError
from odoo.tests.common import TransactionCase, tagged


@tagged('post_install', '-at_install', 'polo')
class TestPoloCs(TransactionCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.company = cls.env['res.company'].create({'name': 'Polo CS Corp'})
        group_internal = cls.env.ref('base.group_user')
        group_cs = cls.env.ref('polo_core.group_polo_cs')
        cls.csm = cls.env['res.users'].create({
            'name': 'CSM Lead',
            'login': 'csm_lead@example.com',
            'company_id': cls.company.id,
            'company_ids': [(6, 0, [cls.company.id])],
            'groups_id': [(6, 0, [group_internal.id, group_cs.id])],
        })
        cls.partner = cls.env['res.partner'].create({
            'name': 'Enterprise Customer SA',
            'is_company': True,
            'company_id': cls.company.id,
        })

    def test_nps_token_secret_fails_loud_on_weak_or_missing_secret(self):
        """NPS token hashing must refuse missing, short, or weak fallback secrets."""
        self.env['ir.config_parameter'].sudo().set_param('polo_cs.nps_token_secret', 'change-me-in-production')
        with patch.dict(os.environ, {'NPS_TOKEN_SECRET': ''}, clear=False):
            with self.assertRaises(ValidationError):
                self.env['polo.cs.nps.survey'].compute_nps_token_hash('raw-token-123')

        strong_secret = 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0'
        self.env['ir.config_parameter'].sudo().set_param('polo_cs.nps_token_secret', strong_secret)
        digest = self.env['polo.cs.nps.survey'].compute_nps_token_hash('raw-token-123')
        self.assertEqual(len(digest), 64)

    def test_nps_category_classification_and_health_churn_crons(self):
        """NPS scores auto-classify detractor/passive/promoter; nightly crons detect churn and compute health."""
        today = fields.Date.context_today(self.env.user)
        sub = self.env['polo.cs.subscription'].with_user(self.csm).create({
            'company_id': self.company.id,
            'partner_id': self.partner.id,
            'plan_name': 'Enterprise Global',
            'arr_micros': 4_500_000_000_000,  # 4.5M ARR (> int32 max)
            'start_date': today - timedelta(days=300),
            'renewal_date': today + timedelta(days=45),
            'seats': 25,
            'status': 'active',
        })
        self.assertEqual(sub.arr_micros, 4_500_000_000_000)

        # Create 3 high-priority open cases to trigger support_volume_spike churn detection
        cases = []
        for idx in range(3):
            case = self.env['polo.service.case'].with_user(self.csm).create({
                'company_id': self.company.id,
                'name': f'Critical Incident {idx + 1}',
                'partner_id': self.partner.id,
                'priority': 'high',
            })
            self.assertTrue(case.case_number.startswith('CASE-'))
            cases.append(case)

        detected = self.env['polo.cs.churn.signal'].cron_detect_churn_signals()
        self.assertGreaterEqual(detected, 1)
        signal = self.env['polo.cs.churn.signal'].sudo().search([
            ('partner_id', '=', self.partner.id),
            ('signal_type', '=', 'support_volume_spike'),
        ])
        self.assertTrue(signal)

        # Compute health score (base 85 - high churn 25 - 3*8 urgent cases 24 = 36 -> at_risk)
        computed = self.env['polo.cs.health.score'].cron_compute_health_scores()
        self.assertGreaterEqual(computed, 1)
        latest_health = self.env['polo.cs.health.score'].sudo().search(
            [('partner_id', '=', self.partner.id)],
            order='computed_at desc, id desc',
            limit=1,
        )
        self.assertEqual(latest_health.band, 'at_risk')
        self.assertLess(latest_health.score, 50)

    def test_renewal_90_60_30_and_weekly_expansion_crons(self):
        """Renewal cron auto-creates linked CRM opportunities idempotently; expansion cron flags healthy accounts."""
        today = fields.Date.context_today(self.env.user)
        sub = self.env['polo.cs.subscription'].with_user(self.csm).create({
            'company_id': self.company.id,
            'partner_id': self.partner.id,
            'plan_name': 'Scale Plan',
            'arr_micros': 120_000_000_000,
            'start_date': today - timedelta(days=310),
            'renewal_date': today + timedelta(days=55),
            'seats': 15,
            'status': 'active',
        })

        created_first = self.env['polo.cs.renewal'].cron_create_renewal_opportunities()
        self.assertGreaterEqual(created_first, 1)
        renewal = self.env['polo.cs.renewal'].sudo().search([
            ('subscription_id', '=', sub.id),
        ])
        self.assertEqual(len(renewal), 1)
        self.assertEqual(renewal.days_out_trigger, 60)
        self.assertTrue(renewal.lead_id)

        # Second run is idempotent
        created_second = self.env['polo.cs.renewal'].cron_create_renewal_opportunities()
        self.assertEqual(created_second, 0)

        # Healthy account with promoter NPS triggers expansion scan
        self.env['polo.cs.health.score'].sudo().create({
            'company_id': self.company.id,
            'partner_id': self.partner.id,
            'score': 92,
        })
        survey = self.env['polo.cs.nps.survey'].with_user(self.csm).create({
            'company_id': self.company.id,
            'partner_id': self.partner.id,
            'contact_email': 'vp@enterprise.example.com',
            'token_hash': 'f' * 64,
        })
        resp = self.env['polo.cs.nps.response'].with_user(self.csm).create({
            'company_id': self.company.id,
            'survey_id': survey.id,
            'partner_id': self.partner.id,
            'score': 10,
            'comment': 'Best presales platform we have used.',
        })
        self.assertEqual(resp.category, 'promoter')
        self.assertEqual(survey.status, 'responded')

        exp_created = self.env['polo.cs.expansion'].cron_weekly_expansion_scan()
        self.assertGreaterEqual(exp_created, 1)
        expansion = self.env['polo.cs.expansion'].sudo().search([
            ('partner_id', '=', self.partner.id),
        ])
        self.assertTrue(expansion)
        self.assertEqual(expansion[0].signal_type, 'feature_upsell')
