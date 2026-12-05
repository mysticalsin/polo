# -*- coding: utf-8 -*-
from datetime import timedelta

from odoo import fields
from odoo.exceptions import UserError, ValidationError
from odoo.tests import TransactionCase, tagged

from ..models.polo_bid_score import compute_bid_composite


@tagged('post_install', '-at_install', 'polo_bid')
class TestPoloBid(TransactionCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.company = cls.env['res.company'].create({'name': 'Polo Bid Test Corp'})
        cls.partner = cls.env['res.partner'].create({
            'name': 'Acme Enterprise',
            'is_company': True,
            'company_id': cls.company.id,
        })
        cls.contact = cls.env['res.partner'].create({
            'name': 'Alice CTO',
            'is_company': False,
            'parent_id': cls.partner.id,
            'company_id': cls.company.id,
        })
        cls.env = cls.env(context=dict(cls.env.context, allowed_company_ids=[cls.company.id]))

    def test_01_seven_canonical_stages_seeded(self):
        """Verify all 7 canonical stage_keys are seeded on crm.stage."""
        stages = self.env['crm.stage'].search([('stage_key', '!=', False)])
        expected = {
            's1_lead',
            's1_ongoing',
            's2_sent',
            's3_technical_iteration',
            's4_negotiation',
            'closed_won',
            'closed_lost',
        }
        self.assertTrue(expected.issubset(set(stages.mapped('stage_key'))))

    def test_02_64bit_micros_exceeding_int32_synced_with_expected_revenue(self):
        """Verify 64-bit BIGINT value_micros > 2^31 ($5,000,000 = 5_000_000_000_000 micros) persists losslessly."""
        five_million_micros = 5_000_000_000_000
        opp = self.env['crm.lead'].with_company(self.company).create({
            'name': 'Mega Cloud RFP',
            'type': 'opportunity',
            'company_id': self.company.id,
            'partner_id': self.partner.id,
            'value_micros': five_million_micros,
        })
        self.assertTrue(opp.opp_code and opp.opp_code.startswith('OPP-'))
        opp.invalidate_recordset()
        self.assertEqual(opp.value_micros, five_million_micros)
        self.assertAlmostEqual(opp.expected_revenue, 5_000_000.0, places=2)

        # Bidirectional sync from expected_revenue -> value_micros
        opp.write({'expected_revenue': 12_345_678.90})
        self.assertEqual(opp.value_micros, 12_345_678_900_000)

    def test_03_bid_no_bid_10_criteria_math_override_and_memos_l1(self):
        """Verify 10-criteria math, 30-char override enforcement, and automatic L1 MemOS trace."""
        opp = self.env['crm.lead'].with_company(self.company).create({
            'name': 'Core Banking Modernization',
            'type': 'opportunity',
            'company_id': self.company.id,
            'partner_id': self.partner.id,
            'value_micros': 2_500_000_000_000,
        })

        # All 4s -> 80/100 -> 'bid'
        bid_score = self.env['polo.bid.score'].with_company(self.company).create({
            'company_id': self.company.id,
            'lead_id': opp.id,
            'score_strategic_fit': 4,
            'score_relationship': 4,
            'score_competitive': 4,
            'score_tech_capability': 4,
            'score_resource_avail': 4,
            'score_solution_ready': 4,
            'score_deal_size': 4,
            'score_payment_terms': 4,
            'score_financial_risk': 4,
            'score_timeline_risk': 4,
        })
        self.assertEqual(bid_score.total_score, 80)
        self.assertEqual(bid_score.verdict, 'bid')
        self.assertEqual(bid_score.recommendation, 'bid')
        self.assertEqual(bid_score.version, 1)

        # Auto-written L1 MemOS trace verified
        traces = self.env['polo.memos.trace'].search([
            ('company_id', '=', self.company.id),
            ('tier', '=', 'l1'),
            ('entity_model', '=', 'crm.lead'),
            ('entity_res_id', '=', opp.id),
            ('action', '=', 'bid_score.created'),
        ])
        self.assertEqual(len(traces), 1)

        # Caution band: all 3s -> 60/100 -> 'caution'
        caution_res = compute_bid_composite({
            'strategic_fit': 3, 'relationship': 3, 'competitive': 3,
            'tech_capability': 3, 'resource_avail': 3, 'solution_ready': 3,
            'deal_size': 3, 'payment_terms': 3, 'financial_risk': 3, 'timeline_risk': 3,
        })
        self.assertEqual(caution_res['total_score'], 60)
        self.assertEqual(caution_res['verdict'], 'caution')

        # Override with < 30 char reason MUST fail
        with self.assertRaises(ValidationError):
            self.env['polo.bid.score'].with_company(self.company).create({
                'company_id': self.company.id,
                'lead_id': opp.id,
                'score_strategic_fit': 1,
                'override_verdict': 'bid',
                'override_reason': 'Too short justification',
            })

        # Override with >= 30 char reason succeeds (version 2)
        overridden = self.env['polo.bid.score'].with_company(self.company).create({
            'company_id': self.company.id,
            'lead_id': opp.id,
            'score_strategic_fit': 2,
            'override_verdict': 'bid',
            'override_reason': 'Strategic flagship logo approved directly by VP PreSales and CFO.',
        })
        self.assertEqual(overridden.version, 2)
        self.assertEqual(overridden.verdict, 'no_bid')
        self.assertEqual(overridden.recommendation, 'override')

    def test_04_atomic_lead_convert_prevents_double_mint(self):
        """Verify convert_lead_atomic() mints opportunity once and blocks double conversion."""
        lead = self.env['crm.lead'].with_company(self.company).create({
            'name': 'Inbound Security RFP Lead',
            'type': 'lead',
            'company_id': self.company.id,
            'partner_id': self.partner.id,
            'value_micros': 750_000_000_000,
        })
        opp = lead.convert_lead_atomic()
        self.assertEqual(opp.type, 'opportunity')
        self.assertTrue(opp.opp_code.startswith('OPP-'))
        self.assertEqual(opp.value_micros, 750_000_000_000)
        self.assertEqual(lead.polo_lead_status, 'converted')
        self.assertEqual(lead.converted_opp_id, opp)

        # Second conversion attempt MUST fail (prevent double-mint)
        with self.assertRaises(UserError):
            lead.convert_lead_atomic()

    def test_05_memos_l1_l2_l3_and_win_loss_dominant_pattern(self):
        """Verify MemOS L1/L2/L3 lifecycle and Win/Loss org-wide dominant reason aggregation."""
        now = fields.Datetime.now()
        policy = self.env['polo.memos.policy'].create({
            'company_id': self.company.id,
            'key': 'pricing.discount_floor',
            'category': 'commercial',
            'insight': 'Opportunities with >15% unapproved discount lose margin without raising win rate.',
            'confidence_bps': 8200,
        })
        self.assertEqual(policy.confidence_bps, 8200)

        active_belief = self.env['polo.memos.world.model'].create({
            'company_id': self.company.id,
            'domain': 'market',
            'key': 'eu_sovereign_cloud_demand',
            'value_json': '{"trend": "accelerating"}',
            'trend': 'rising',
            'expires_at': now + timedelta(days=30),
        })
        expired_belief = self.env['polo.memos.world.model'].create({
            'company_id': self.company.id,
            'domain': 'market',
            'key': 'stale_belief',
            'value_json': '{}',
            'expires_at': now - timedelta(days=1),
        })
        unexpired = self.env['polo.memos.world.model'].get_active_beliefs(company_id=self.company.id)
        self.assertIn(active_belief, unexpired)
        self.assertNotIn(expired_belief, unexpired)

        # Create 3 lost opportunities: 2 on 'price', 1 on 'timing' -> 'price' (66.67%) is dominant!
        for idx, reason in enumerate(('price', 'price', 'timing'), start=1):
            opp = self.env['crm.lead'].with_company(self.company).create({
                'name': f'Lost Deal {idx}',
                'type': 'opportunity',
                'company_id': self.company.id,
                'partner_id': self.partner.id,
            })
            self.env['polo.win.loss'].create({
                'company_id': self.company.id,
                'lead_id': opp.id,
                'outcome': 'lost',
                'reason_code': reason,
            })

        patterns = self.env['polo.win.loss'].get_org_loss_patterns(company_id=self.company.id)
        self.assertEqual(patterns['total_losses'], 3)
        self.assertTrue(patterns['alert_flagged'])
        self.assertEqual(patterns['dominant_reason']['reason_code'], 'price')
        self.assertAlmostEqual(patterns['dominant_reason']['percentage'], 66.67, places=2)

    def test_06_hindsight_memos_bank_isolation_and_sync_fields(self):
        """Verify canonical per-company hindsight_bank_id isolation and Hindsight L1/L2/L3 metadata."""
        company_b = self.env['res.company'].create({'name': 'Polo Hindsight Tenant B'})
        self.assertTrue(self.company.legacy_uuid)
        self.assertTrue(company_b.legacy_uuid)
        self.assertNotEqual(self.company.legacy_uuid, company_b.legacy_uuid)

        Trace = self.env['polo.memos.trace']
        expected_bank_a = f"polo-org-{self.company.legacy_uuid}"
        expected_bank_b = f"polo-org-{company_b.legacy_uuid}"
        self.assertEqual(Trace.with_company(self.company).get_hindsight_bank_id(), expected_bank_a)
        self.assertEqual(Trace.get_hindsight_bank_id(self.company), expected_bank_a)
        self.assertEqual(Trace.get_hindsight_bank_id(company_b), expected_bank_b)
        self.assertNotEqual(expected_bank_a, expected_bank_b)

        # Fallback to numeric company ID when legacy_uuid is unset
        company_no_uuid = self.env['res.company'].create({'name': 'Polo Fallback Bank Corp'})
        company_no_uuid.write({'legacy_uuid': False})
        self.assertEqual(
            Trace.get_hindsight_bank_id(company_no_uuid),
            f"polo-org-{company_no_uuid.id}",
        )

        # Create L1 traces across two companies and verify stored bank_id & sync states
        trace_a = Trace.create({
            'company_id': self.company.id,
            'tier': 'l1',
            'module': 'rfp',
            'entity_model': 'crm.lead',
            'entity_res_id': 101,
            'action': 'rfp.requirements_extracted',
            'payload_json': '{"count": 42}',
        })
        trace_b = Trace.create({
            'company_id': company_b.id,
            'tier': 'l1',
            'module': 'bid_score',
            'entity_model': 'crm.lead',
            'entity_res_id': 202,
            'action': 'bid_score.created',
            'payload_json': '{"total_score": 85}',
            'hindsight_document_id': 'doc-tenant-b-001',
            'hindsight_sync_state': 'retained',
        })
        self.assertEqual(trace_a.hindsight_bank_id, expected_bank_a)
        self.assertEqual(trace_a.hindsight_sync_state, 'pending')
        self.assertEqual(trace_b.hindsight_bank_id, expected_bank_b)
        self.assertEqual(trace_b.hindsight_document_id, 'doc-tenant-b-001')
        self.assertEqual(trace_b.hindsight_sync_state, 'retained')
        self.assertNotEqual(trace_a.hindsight_bank_id, trace_b.hindsight_bank_id)

        # Verify all sync state transitions (retained, skipped_tier_d, erased_gdpr, error)
        for state in ('retained', 'skipped_tier_d', 'erased_gdpr', 'error'):
            trace_a.write({'hindsight_sync_state': state})
            self.assertEqual(trace_a.hindsight_sync_state, state)
        trace_a.write({'hindsight_document_id': 'doc-tenant-a-001', 'hindsight_sync_state': 'retained'})
        self.assertEqual(trace_a.hindsight_document_id, 'doc-tenant-a-001')

        # Verify real multi-company ir.rule isolation prevents Tenant A user seeing Tenant B traces
        viewer_a = self.env['res.users'].create({
            'name': 'Tenant A Viewer',
            'login': 'tenant_a_hindsight_viewer@example.com',
            'company_id': self.company.id,
            'company_ids': [(6, 0, [self.company.id])],
            'groups_id': [(6, 0, [
                self.env.ref('base.group_user').id,
                self.env.ref('polo_core.group_polo_viewer').id,
            ])],
        })
        visible_traces = Trace.with_user(viewer_a).with_company(self.company).search([
            ('id', 'in', [trace_a.id, trace_b.id]),
        ])
        self.assertEqual(visible_traces, trace_a)

        # Verify L2 hindsight_directive_id and L3 hindsight_mental_model_id across both companies
        now = fields.Datetime.now()
        policy_a = self.env['polo.memos.policy'].create({
            'company_id': self.company.id,
            'key': 'rfp.cite_or_omit',
            'category': 'compliance',
            'insight': 'Never cite unverified certifications in public-sector tenders.',
            'hindsight_directive_id': 'dir-tenant-a-cite-or-omit',
        })
        policy_b = self.env['polo.memos.policy'].create({
            'company_id': company_b.id,
            'key': 'rfp.cite_or_omit',
            'category': 'compliance',
            'insight': 'Always flag ISO 27001 gap before price submission.',
            'hindsight_directive_id': 'dir-tenant-b-iso27001',
        })
        self.assertEqual(policy_a.hindsight_directive_id, 'dir-tenant-a-cite-or-omit')
        self.assertEqual(policy_b.hindsight_directive_id, 'dir-tenant-b-iso27001')

        wm_a = self.env['polo.memos.world.model'].create({
            'company_id': self.company.id,
            'domain': 'bid_lessons',
            'key': 'bid-lessons-org',
            'value_json': '{"win_drivers": ["sovereign_cloud"]}',
            'expires_at': now + timedelta(days=90),
            'hindsight_mental_model_id': 'bid-lessons-org',
        })
        wm_b = self.env['polo.memos.world.model'].create({
            'company_id': company_b.id,
            'domain': 'account_health',
            'key': 'kam-account-health-42',
            'value_json': '{"nps_trend": "rising"}',
            'expires_at': now + timedelta(days=30),
            'hindsight_mental_model_id': 'kam-account-health-42',
        })
        self.assertEqual(wm_a.hindsight_mental_model_id, 'bid-lessons-org')
        self.assertEqual(wm_b.hindsight_mental_model_id, 'kam-account-health-42')

