from odoo.exceptions import AccessError, ValidationError
from odoo.tests.common import TransactionCase, tagged


@tagged('post_install', '-at_install', 'polo')
class TestPoloAccountIntel(TransactionCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.company_a = cls.env['res.company'].create({'name': 'Polo Intel Corp A'})
        cls.company_b = cls.env['res.company'].create({'name': 'Polo Intel Corp B'})
        group_internal = cls.env.ref('base.group_user')
        group_viewer = cls.env.ref('polo_core.group_polo_viewer')
        group_user = cls.env.ref('polo_core.group_polo_user')

        cls.user_a = cls.env['res.users'].create({
            'name': 'Analyst A',
            'login': 'intel_analyst_a@example.com',
            'company_id': cls.company_a.id,
            'company_ids': [(6, 0, [cls.company_a.id])],
            'groups_id': [(6, 0, [group_internal.id, group_viewer.id, group_user.id])],
        })
        cls.user_b = cls.env['res.users'].create({
            'name': 'Analyst B',
            'login': 'intel_analyst_b@example.com',
            'company_id': cls.company_b.id,
            'company_ids': [(6, 0, [cls.company_b.id])],
            'groups_id': [(6, 0, [group_internal.id, group_viewer.id, group_user.id])],
        })
        cls.unprivileged_user = cls.env['res.users'].create({
            'name': 'No Polo Group User',
            'login': 'no_polo_group_intel@example.com',
            'company_id': cls.company_a.id,
            'company_ids': [(6, 0, [cls.company_a.id])],
            'groups_id': [(6, 0, [cls.env.ref('base.group_user').id])],
        })
        cls.account_a = cls.env['res.partner'].create({
            'name': 'Acme Industries',
            'is_company': True,
            'company_id': cls.company_a.id,
        })

    def test_enrichment_override_precedence(self):
        """Human field overrides must always take precedence over external enrichment."""
        self.env['polo.account.enrichment'].with_user(self.user_a).create({
            'partner_id': self.account_a.id,
            'company_id': self.company_a.id,
            'provider': 'apollo',
            'source_trust': 'external',
            'confidence_bps': 7800,
            'payload_json': {'industry': 'Manufacturing', 'headquarters': 'Lyon'},
        })
        self.env['polo.company.field.override'].with_user(self.user_a).create({
            'partner_id': self.account_a.id,
            'company_id': self.company_a.id,
            'field_name': 'headquarters',
            'override_value': 'Paris',
            'reason': 'Confirmed by CFO during QBR',
        })
        profile = self.account_a.with_user(self.user_a).get_effective_account_profile()
        self.assertEqual(profile['industry']['value'], 'Manufacturing')
        self.assertEqual(profile['industry']['source_trust'], 'external')
        self.assertEqual(profile['headquarters']['value'], 'Paris')
        self.assertEqual(profile['headquarters']['source_trust'], 'internal')
        self.assertTrue(profile['headquarters']['overridden'])

    def test_ai_insight_strictly_pending_and_human_gated(self):
        """AI insights default to pending, block direct active creation, and require human actor to accept/reject."""
        with self.assertRaises(ValidationError):
            self.env['polo.ai.insight'].with_user(self.user_a).create({
                'partner_id': self.account_a.id,
                'company_id': self.company_a.id,
                'title': 'Direct Active Attempt',
                'body': 'Should be blocked.',
                'status': 'active',
            })

        insight = self.env['polo.ai.insight'].with_user(self.user_a).create({
            'partner_id': self.account_a.id,
            'company_id': self.company_a.id,
            'source': 'polo_ai',
            'kind': 'expansion',
            'title': 'Cloud Migration Opportunity',
            'body': 'Account announced multi-region cloud rollout.',
            'confidence_bps': 8600,
        })
        self.assertEqual(insight.status, 'pending')

        # Automated / API key context cannot approve insights
        with self.assertRaises(AccessError):
            insight.with_user(self.user_a).with_context(polo_actor_type='agent').action_accept()

        # Human actor can accept
        insight.with_user(self.user_a).action_accept()
        self.assertEqual(insight.status, 'active')
        self.assertEqual(insight.reviewed_by_id, self.user_a)
        self.assertTrue(insight.reviewed_at)

    def test_governance_meeting_rbac_and_company_isolation(self):
        """Governance meetings must block non-viewer users and enforce multi-company isolation."""
        meeting = self.env['polo.governance.meeting'].with_user(self.user_a).create({
            'partner_id': self.account_a.id,
            'company_id': self.company_a.id,
            'title': 'Q4 Executive Steering Committee',
            'meeting_type': 'quarterly_c_level',
            'summary': 'Reviewed MSA renewal and SLA targets.',
        })

        # Unprivileged user without polo_core.group_polo_viewer gets AccessError
        with self.assertRaises(AccessError):
            self.env['polo.governance.meeting'].with_user(self.unprivileged_user).search([])

        # User in Company B cannot see Company A's governance meeting
        visible_to_b = self.env['polo.governance.meeting'].with_user(self.user_b).search([
            ('id', '=', meeting.id),
        ])
        self.assertFalse(visible_to_b)

    def test_cross_sell_and_sector_metric_bigint_micros(self):
        """64-bit micros fields must hold >32-bit values accurately without overflow."""
        large_micros = 12_500_000_000_000  # 12.5M currency units in micros (> int32 max)
        cross_sell = self.env['polo.cross.sell'].with_user(self.user_a).create({
            'partner_id': self.account_a.id,
            'company_id': self.company_a.id,
            'offer_name': 'Data Platform Modernization',
            'competency': 'Data & AI',
            'estimated_value_micros': large_micros,
        })
        self.assertEqual(cross_sell.estimated_value_micros, large_micros)
        self.assertAlmostEqual(cross_sell.estimated_value, 12_500_000.0, places=2)

        metric = self.env['polo.sector.metric'].with_user(self.user_a).create({
            'sector': 'Aerospace',
            'partner_id': self.account_a.id,
            'company_id': self.company_a.id,
            'fte_count': 42,
            'revenue_micros': large_micros,
        })
        self.assertEqual(metric.revenue_micros, large_micros)
        self.assertEqual(metric.fte_count, 42)
