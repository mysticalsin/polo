# -*- coding: utf-8 -*-
import json

from odoo.exceptions import AccessError, UserError, ValidationError
from odoo.tests import TransactionCase, tagged


@tagged('post_install', '-at_install', 'polo_kam')
class TestPoloKam(TransactionCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.company = cls.env['res.company'].create({'name': 'Polo KAM Corp'})
        cls.group_kam = cls.env.ref('polo_core.group_polo_kam')
        cls.kam_user = cls.env['res.users'].with_context(no_reset_password=True).create({
            'name': 'Claire KAM',
            'login': 'claire.kam@polo.test',
            'company_id': cls.company.id,
            'company_ids': [(6, 0, [cls.company.id])],
            'groups_id': [(6, 0, [cls.env.ref('base.group_user').id, cls.group_kam.id])],
            'polo_role_code': 'kam',
            'polo_rbac_role_ids': [(6, 0, [cls.env.ref('polo_core.role_kam').id])],
        })
        cls.account = cls.env['res.partner'].create({
            'name': 'CI Financial',
            'is_company': True,
            'company_id': cls.company.id,
            'account_tier': 'top',
            'top_account_rank': 1,
            'kam_status': 'active',
            'kam_owner_model': 'presales_driven',
            'key_account_owner_id': cls.kam_user.id,
        })

    def test_01_initiative_illegal_transitions_and_atomic_lead_to_opportunity(self):
        """Verify strict 4-stage transition guard, dropped_reason, and atomic crm.lead + polo.kam.handoff minting."""
        init = self.env['polo.kam.initiative'].with_company(self.company).create({
            'company_id': self.company.id,
            'partner_id': self.account.id,
            'title': 'Cloud Data Mesh Expansion',
            'estimated_value_micros': 3_200_000_000_000,  # $3.2M (> int32!)
            'owner_id': self.kam_user.id,
        })
        self.assertEqual(init.stage, 'initiative')

        # Illegal jump initiative -> opportunity MUST be rejected
        with self.assertRaises(ValidationError):
            init.transition_stage('opportunity')

        # Dropping without dropped_reason MUST be rejected
        with self.assertRaises(ValidationError):
            init.transition_stage('dropped', dropped_reason='   ')

        # Optimistic concurrency check mismatch MUST fail
        with self.assertRaises(UserError):
            init.transition_stage('lead', expected_stage='lead')

        # Valid initiative -> lead
        init.transition_stage('lead', expected_stage='initiative')
        self.assertEqual(init.stage, 'lead')

        # Atomic lead -> opportunity mints BOTH crm.lead and 1:1 polo.kam.handoff!
        result = init.transition_stage('opportunity', expected_stage='lead')
        opp = result['opportunity']
        handoff = result['handoff']

        self.assertEqual(init.stage, 'opportunity')
        self.assertEqual(init.converted_lead_id, opp)
        self.assertTrue(opp.opp_code and opp.opp_code.startswith('OPP-'))
        self.assertEqual(opp.value_micros, 3_200_000_000_000)
        self.assertEqual(handoff.initiative_id, init)
        self.assertEqual(handoff.lead_id, opp)
        self.assertEqual(handoff.status, 'draft')

        # Terminal stage opportunity cannot transition further
        with self.assertRaises(ValidationError):
            init.transition_stage('dropped', dropped_reason='Too late')

    def test_02_session_draft_human_only_approval_and_atomic_commit(self):
        """Verify API/MCP actor cannot approve draft; human KAM commits note/initiatives/tasks atomically."""
        session = self.env['polo.kam.session'].with_company(self.company).create({
            'company_id': self.company.id,
            'partner_id': self.account.id,
            'title': 'Q4 Architecture Workshop',
            'source_type': 'dust_push',
            'transcript_text': 'Client wants SOC modernization and follow-up security briefing.',
        })
        draft = self.env['polo.kam.session.draft'].with_company(self.company).create({
            'company_id': self.company.id,
            'partner_id': self.account.id,
            'session_id': session.id,
            'status': 'pending',
            'source': 'dust_kam_agent',
            'note_draft_json': json.dumps({
                'title': 'Q4 Workshop Synthesis',
                'summary': 'Agreed to scope SOC modernization for Q1.',
            }),
            'initiative_drafts_json': json.dumps([{
                'temp_key': 'soc_mod',
                'title': 'SOC Modernization Wave 1',
                'priority': 'high',
                'estimated_value_micros': 1_500_000_000_000,
            }]),
            'task_drafts_json': json.dumps([{
                'title': 'Send SOC reference architecture deck',
                'initiative_temp_key': 'soc_mod',
            }]),
        })

        # API/MCP caller MUST be rejected unconditionally!
        with self.assertRaises(AccessError):
            draft.with_user(self.kam_user).with_context(
                polo_actor_type='api', polo_api_key_id='key-kam-01'
            ).approve_draft()

        # Human KAM user approves -> atomically commits note, initiative, and task!
        res = draft.with_user(self.kam_user).with_company(self.company).approve_draft()
        self.assertEqual(draft.status, 'approved')
        self.assertEqual(session.ai_note_status, 'approved')
        self.assertEqual(len(res['initiatives']), 1)
        self.assertEqual(len(res['tasks']), 1)
        self.assertEqual(res['tasks'].kam_initiative_id, res['initiatives'])
        self.assertEqual(res['initiatives'].estimated_value_micros, 1_500_000_000_000)

        # Double approval MUST fail (pending guard)
        with self.assertRaises(UserError):
            draft.with_user(self.kam_user).with_company(self.company).approve_draft()

    def test_03_abc_handoff_export_and_external_ref_confirmation_guard(self):
        """Verify ABC/OM handoff builds structured JSON and refuses confirmation without external_ref."""
        init = self.env['polo.kam.initiative'].with_company(self.company).create({
            'company_id': self.company.id,
            'partner_id': self.account.id,
            'title': 'Payments Core Upgrade',
            'estimated_value_micros': 900_000_000_000,
            'owner_id': self.kam_user.id,
        })
        init.transition_stage('lead')
        handoff = init.transition_stage('opportunity')['handoff']

        # Cannot confirm while still draft
        with self.assertRaises(UserError):
            handoff.action_confirm(external_ref='ABC-999')

        payload = handoff.action_export()
        self.assertEqual(handoff.status, 'exported')
        self.assertEqual(payload['schema'], 'abc-om-handoff-v1')
        self.assertEqual(payload['account']['name'], 'CI Financial')
        self.assertEqual(payload['initiative']['estimated_value_micros'], 900_000_000_000)

        # Confirming without external_ref MUST fail!
        with self.assertRaises(ValidationError):
            handoff.action_confirm(external_ref='   ')

        # Confirming WITH external_ref succeeds!
        handoff.action_confirm(external_ref='ABC-OM-2026-0042')
        self.assertEqual(handoff.status, 'confirmed')
        self.assertEqual(handoff.external_ref, 'ABC-OM-2026-0042')

    def test_04_prospection_reconcile_on_absent_and_manual_preservation(self):
        """Verify reconcile_batch() soft-deletes absent ABC mirror rows while preserving manual entries."""
        Prospection = self.env['polo.kam.prospection']

        manual = Prospection.log_manual_prospection(
            action_type='executive_lunch',
            partner_id=self.account.id,
            owner_id=self.kam_user.id,
            notes='Met CIO at Paris summit',
            company_id=self.company.id,
        )

        # Batch 1 imports EXT-1 and EXT-2
        stats1 = Prospection.reconcile_batch(
            company_id=self.company.id,
            sync_batch_id='batch-001',
            rows=[
                {'external_id': 'EXT-1', 'partner_id': self.account.id, 'action_type': 'call'},
                {'external_id': 'EXT-2', 'partner_id': self.account.id, 'action_type': 'email'},
            ],
            source='abc',
        )
        self.assertEqual(stats1['created'], 2)
        self.assertEqual(stats1['soft_deleted'], 0)

        # Batch 2 keeps EXT-1, adds EXT-3, omits EXT-2 -> EXT-2 soft-deleted, manual preserved!
        stats2 = Prospection.reconcile_batch(
            company_id=self.company.id,
            sync_batch_id='batch-002',
            rows=[
                {'external_id': 'EXT-1', 'partner_id': self.account.id, 'action_type': 'call'},
                {'external_id': 'EXT-3', 'partner_id': self.account.id, 'action_type': 'meeting'},
            ],
            source='abc',
        )
        self.assertEqual(stats2['updated'], 1)
        self.assertEqual(stats2['created'], 1)
        self.assertEqual(stats2['soft_deleted'], 1)

        ext2 = Prospection.with_context(active_test=False).search([
            ('company_id', '=', self.company.id),
            ('source', '=', 'abc'),
            ('external_id', '=', 'EXT-2'),
        ])
        self.assertFalse(ext2.active)
        self.assertTrue(ext2.deleted_at)
        self.assertTrue(manual.active)

    def test_05_gam_global_account_hierarchy_rollup_and_gam_group(self):
        """Verify GAM multi-country parent+subsidiary rollups (pipeline, countries, initiatives) & GAM->KAM group hierarchy."""
        group_gam = self.env.ref('polo_core.group_polo_gam')
        group_kam = self.env.ref('polo_core.group_polo_kam')
        group_mgr = self.env.ref('polo_core.group_polo_manager')
        self.assertIn(group_kam, group_gam.implied_ids)
        self.assertIn(group_gam, group_mgr.implied_ids)

        gam_user = self.env['res.users'].with_context(no_reset_password=True).create({
            'name': 'Henri GAM',
            'login': 'henri.gam@polo.test',
            'company_id': self.company.id,
            'company_ids': [(6, 0, [self.company.id])],
            'groups_id': [(6, 0, [self.env.ref('base.group_user').id, group_gam.id])],
            'polo_role_code': 'gam',
            'polo_rbac_role_ids': [(6, 0, [self.env.ref('polo_core.role_gam').id])],
        })
        self.assertTrue(gam_user.has_group('polo_core.group_polo_kam'))

        country_fr = self.env.ref('base.fr')
        country_de = self.env.ref('base.de')

        parent_hq = self.env['res.partner'].create({
            'name': 'EuroGlobal Holdings SA',
            'is_company': True,
            'company_id': self.company.id,
            'is_global_account': True,
            'account_tier': 'top',
            'global_account_owner_id': gam_user.id,
            'gam_region_scope': 'global',
            'gam_executive_summary': 'Pan-European cloud & AI consolidation across FR and DE.',
            'country_id': country_fr.id,
        })
        sub_fr = self.env['res.partner'].create({
            'name': 'EuroGlobal France SAS',
            'is_company': True,
            'parent_id': parent_hq.id,
            'company_id': self.company.id,
            'country_id': country_fr.id,
        })
        sub_de = self.env['res.partner'].create({
            'name': 'EuroGlobal Deutschland GmbH',
            'is_company': True,
            'parent_id': parent_hq.id,
            'company_id': self.company.id,
            'country_id': country_de.id,
        })

        open_stage = self.env['crm.stage'].search([('stage_key', '=', 's1_ongoing')], limit=1)
        won_stage = self.env['crm.stage'].search([('stage_key', '=', 'closed_won')], limit=1)

        # Open deals across parent + 2 subsidiaries totaling $5.0M (> int32 max!)
        Lead = self.env['crm.lead'].with_company(self.company)
        Lead.create({
            'name': 'HQ Global Framework Deal',
            'type': 'opportunity',
            'company_id': self.company.id,
            'partner_id': parent_hq.id,
            'stage_id': open_stage.id if open_stage else False,
            'value_micros': 1_500_000_000_000,
        })
        Lead.create({
            'name': 'France Cloud Migration',
            'type': 'opportunity',
            'company_id': self.company.id,
            'partner_id': sub_fr.id,
            'stage_id': open_stage.id if open_stage else False,
            'value_micros': 2_500_000_000_000,
        })
        Lead.create({
            'name': 'Germany Sovereign AI Hub',
            'type': 'opportunity',
            'company_id': self.company.id,
            'partner_id': sub_de.id,
            'stage_id': open_stage.id if open_stage else False,
            'value_micros': 1_000_000_000_000,
        })
        # Closed-won deal must NOT inflate open rolled-up pipeline!
        if won_stage:
            Lead.create({
                'name': 'Legacy Closed Won Deal',
                'type': 'opportunity',
                'company_id': self.company.id,
                'partner_id': sub_de.id,
                'stage_id': won_stage.id,
                'value_micros': 999_000_000_000,
            })

        # Open KAM initiatives across parent & Germany subsidiary
        Init = self.env['polo.kam.initiative'].with_company(self.company)
        Init.create({
            'company_id': self.company.id,
            'partner_id': parent_hq.id,
            'title': 'Global Zero-Trust Program',
            'stage': 'initiative',
            'owner_id': gam_user.id,
        })
        Init.create({
            'company_id': self.company.id,
            'partner_id': sub_de.id,
            'title': 'Munich Data Platform Rollout',
            'stage': 'lead',
            'owner_id': gam_user.id,
        })

        parent_hq = parent_hq.with_company(self.company)
        parent_hq.invalidate_recordset()
        self.assertEqual(parent_hq.global_subsidiary_count, 2)
        self.assertIn('FR', parent_hq.global_countries_summary)
        self.assertIn('DE', parent_hq.global_countries_summary)
        self.assertEqual(parent_hq.global_open_pipeline_micros, 5_000_000_000_000)
        self.assertAlmostEqual(parent_hq.global_open_pipeline_display, 5_000_000.0, places=2)
        self.assertEqual(parent_hq.global_open_initiatives_count, 2)

