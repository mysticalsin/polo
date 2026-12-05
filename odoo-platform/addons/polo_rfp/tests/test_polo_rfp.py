# -*- coding: utf-8 -*-
import json
from datetime import timedelta

from odoo import fields
from odoo.exceptions import AccessError, UserError, ValidationError
from odoo.tests import TransactionCase, tagged

from ..models.adr0004_scorer import score_evidence_local, value_hash_for


@tagged('post_install', '-at_install', 'polo_rfp')
class TestPoloRfp(TransactionCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.company = cls.env['res.company'].create({'name': 'Polo RFP Corp'})
        cls.partner = cls.env['res.partner'].create({
            'name': 'Ministry of Energy',
            'is_company': True,
            'company_id': cls.company.id,
        })
        cls.opp = cls.env['crm.lead'].with_company(cls.company).create({
            'name': 'EU Sovereign Grid RFP',
            'type': 'opportunity',
            'company_id': cls.company.id,
            'partner_id': cls.partner.id,
        })
        cls.workspace = cls.env['polo.bid.workspace'].create({
            'company_id': cls.company.id,
            'name': 'Sovereign Grid Workspace',
            'lead_id': cls.opp.id,
        })

    def test_01_tier_d_nda_fail_closed_block(self):
        """Verify Tier-D NDA documents fail closed and block AI orchestration."""
        tier_d_doc = self.env['polo.bid.document'].create({
            'company_id': self.company.id,
            'workspace_id': self.workspace.id,
            'lead_id': self.opp.id,
            'title': 'Classified Annex D',
            'nda_tier': 'tier_d_no_ai',
        })
        self.assertFalse(tier_d_doc.is_ai_safe())
        self.assertTrue(self.workspace.has_tier_d_document)

        with self.assertRaises(AccessError):
            tier_d_doc.assert_ai_allowed()

        ver = self.env['polo.document.version'].create({
            'company_id': self.company.id,
            'bid_document_id': tier_d_doc.id,
            'version_no': 1,
        })
        with self.assertRaises(AccessError):
            self.env['polo.rfp.orchestration'].create({
                'company_id': self.company.id,
                'rfp_request_id': 'req-tier-d-001',
                'workspace_id': self.workspace.id,
                'lead_id': self.opp.id,
                'document_version_id': ver.id,
            })

    def test_02_bid_fact_propose_accept_supersede_dismiss_and_evidence_kinds(self):
        """Verify ADR-0003/0004 BidFact propose -> accept -> supersede + dismiss dedupe + evidence_kinds persistence."""
        safe_ws = self.env['polo.bid.workspace'].create({
            'company_id': self.company.id,
            'name': 'Safe BidFact Workspace',
            'lead_id': self.opp.id,
        })
        doc = self.env['polo.bid.document'].create({
            'company_id': self.company.id,
            'workspace_id': safe_ws.id,
            'lead_id': self.opp.id,
            'title': 'Main RFP Spec',
            'nda_tier': 'standard',
        })
        ver = self.env['polo.document.version'].create({
            'company_id': self.company.id,
            'bid_document_id': doc.id,
            'version_no': 1,
        })
        chunk = self.env['polo.source.chunk'].create({
            'company_id': self.company.id,
            'bid_document_id': doc.id,
            'document_version_id': ver.id,
            'chunk_index': 0,
            'page_start': 4,
            'page_end': 4,
            'text': 'Section 4.2: All production workloads must be hosted strictly in EU/EEA data centers.',
        })
        req = self.env['polo.rfp.requirement'].create({
            'company_id': self.company.id,
            'workspace_id': safe_ws.id,
            'lead_id': self.opp.id,
            'bid_document_id': doc.id,
            'document_version_id': ver.id,
            'source_chunk_id': chunk.id,
            'external_ref': 'REQ-4.2',
            'text': 'All production workloads must be hosted in EU/EEA.',
        })
        row = self.env['polo.compliance.row'].create({
            'company_id': self.company.id,
            'workspace_id': safe_ws.id,
            'lead_id': self.opp.id,
            'requirement_id': req.id,
        })

        # 1. Propose Fact #1 (VERIFIED band, MUST STILL land PROPOSED per ADR-0003!)
        fact1 = self.env['polo.bid.fact'].propose_fact(
            claim='We host all production workloads in AWS eu-west-1 and eu-central-1.',
            evidence=[
                {'kind': 'rfp.stated-in-document', 'detail': 'RFP §4.2', 'source_chunk_id': chunk.legacy_uuid},
                {'kind': 'compliance.certificate-on-file', 'detail': 'ISO 27001 EU scope'},
            ],
            compliance_row=row,
            verdict='COMPLIANT',
            citations=[{
                'source_chunk': chunk,
                'quote': 'hosted strictly in EU/EEA data centers',
                'evidence_kind': 'rfp.stated-in-document',
            }],
        )
        self.assertEqual(fact1.status, 'PROPOSED')
        self.assertEqual(fact1.band, 'VERIFIED')
        self.assertEqual(fact1.score_bps, 9900)  # 1 - (0.05 * 0.20) = 0.99
        self.assertEqual(
            fact1.get_evidence_kinds(),
            ['rfp.stated-in-document', 'compliance.certificate-on-file'],
        )
        self.assertFalse(row.answer_draft)  # Propose-only did NOT mutate compliance row!

        # 2. Accept Fact #1 -> status APPLIED + Decision records exact evidence_kinds_json!
        dec1 = fact1.accept_fact()
        self.assertEqual(fact1.status, 'APPLIED')
        self.assertEqual(row.answer_draft, fact1.claim)
        self.assertEqual(
            json.loads(dec1.evidence_kinds_json),
            ['rfp.stated-in-document', 'compliance.certificate-on-file'],
        )

        # 3. Propose Fact #2 & accept -> Fact #1 becomes SUPERSEDED!
        fact2 = self.env['polo.bid.fact'].propose_fact(
            claim='All workloads run in SecNumCloud-certified EU/EEA clusters.',
            evidence=[{'kind': 'library.delivered-project', 'detail': 'Project Alpha EU'}],
            compliance_row=row,
            verdict='COMPLIANT',
        )
        self.assertEqual(fact2.status, 'PROPOSED')
        fact2.accept_fact()
        self.assertEqual(fact2.status, 'APPLIED')
        self.assertEqual(fact1.status, 'SUPERSEDED')
        self.assertEqual(fact1.superseded_by_id, fact2)

        # 4. Propose Fact #3 & dismiss -> DISMISSED is terminal & blocks normalized re-proposal!
        fact3 = self.env['polo.bid.fact'].propose_fact(
            claim='We host in US-East with EU replication.',
            evidence=[{'kind': 'web.cited-claim', 'detail': 'Blog post'}],
            compliance_row=row,
            verdict='PARTIAL',
        )
        dec3 = fact3.dismiss_fact(reason='Violates sovereign EU hosting clause.')
        self.assertEqual(fact3.status, 'DISMISSED')
        self.assertEqual(json.loads(dec3.evidence_kinds_json), ['web.cited-claim'])

        # Attempting to re-propose same claim with different casing/punctuation MUST be blocked!
        with self.assertRaises(ValidationError):
            self.env['polo.bid.fact'].propose_fact(
                claim='  WE HOST IN US/EAST WITH EU REPLICATION!! ',
                evidence=[{'kind': 'rfp.stated-in-document', 'detail': 'Retry'}],
                compliance_row=row,
            )

        # Verify ADR-0004 contradiction clamp (0.45 -> POSSIBLE)
        clamped = score_evidence_local([
            {'kind': 'rfp.stated-in-document', 'detail': 'Base ITT'},
            {'kind': 'contradiction', 'detail': 'Amendment 2 forbids cloud'},
        ])
        self.assertAlmostEqual(clamped['score'], 0.45, places=6)
        self.assertEqual(clamped['band'], 'POSSIBLE')
        self.assertEqual(
            value_hash_for('EU/EEA hosting!'),
            value_hash_for('eu eea hosting'),
        )

    def test_03_gate2_blocks_on_unresolved_critical_and_forwards_approval_confirmed(self):
        """Verify Gate 2 blocks on open critical review issue and forwards approval_confirmed=True once resolved."""
        safe_ws = self.env['polo.bid.workspace'].create({
            'company_id': self.company.id,
            'name': 'Gate 2 Workspace',
            'lead_id': self.opp.id,
        })
        doc = self.env['polo.bid.document'].create({
            'company_id': self.company.id,
            'workspace_id': safe_ws.id,
            'title': 'RFP Main',
            'nda_tier': 'public',
        })
        ver = self.env['polo.document.version'].create({
            'company_id': self.company.id,
            'bid_document_id': doc.id,
            'version_no': 1,
        })
        proposal = self.env['polo.proposal'].create({
            'company_id': self.company.id,
            'workspace_id': safe_ws.id,
            'lead_id': self.opp.id,
            'name': 'Proposal v1',
        })
        orch = self.env['polo.rfp.orchestration'].create({
            'company_id': self.company.id,
            'rfp_request_id': 'req-gate2-001',
            'workspace_id': safe_ws.id,
            'lead_id': self.opp.id,
            'proposal_id': proposal.id,
            'document_version_id': ver.id,
        })
        gate2 = orch.action_pause_for_gate('rfp_approve')

        issue = self.env['polo.review.issue'].create({
            'company_id': self.company.id,
            'workspace_id': safe_ws.id,
            'lead_id': self.opp.id,
            'proposal_id': proposal.id,
            'severity': 'critical',
            'status': 'open',
            'title': 'Uncapped Indemnity Clause',
            'description': 'Draft accepts unlimited liability.',
        })

        # Gate 2 MUST reject approval while critical issue is open
        with self.assertRaises(UserError):
            gate2.action_approve()
        self.assertFalse(orch.approval_confirmed)

        # compliance_fill blocked while approval_confirmed is False
        with self.assertRaises(UserError):
            orch.action_start_phase('compliance_fill')

        # Resolve critical issue -> Gate 2 approves & forwards approval_confirmed=True!
        issue.action_resolve()
        gate2.action_approve(decision_notes='Indemnity capped at 12 months fees.')
        self.assertEqual(gate2.status, 'approved')
        self.assertTrue(orch.approval_confirmed)
        self.assertEqual(orch.state, 'approved')

        # compliance_fill now succeeds!
        orch.action_start_phase('compliance_fill')
        self.assertEqual(orch.current_phase, 'compliance_fill')

    def test_04_stuck_run_reaper_preserves_awaiting_approval_and_paused(self):
        """Verify 5-min reaper fails stale running/queued runs >30m and NEVER touches awaiting_approval/paused."""
        safe_ws = self.env['polo.bid.workspace'].create({
            'company_id': self.company.id,
            'name': 'Reaper Workspace',
            'lead_id': self.opp.id,
        })
        doc = self.env['polo.bid.document'].create({
            'company_id': self.company.id,
            'workspace_id': safe_ws.id,
            'title': 'Reaper RFP',
            'nda_tier': 'public',
        })
        ver = self.env['polo.document.version'].create({
            'company_id': self.company.id,
            'bid_document_id': doc.id,
            'version_no': 1,
        })
        stale_ts = fields.Datetime.now() - timedelta(minutes=45)

        stale_running = self.env['polo.rfp.orchestration'].create({
            'company_id': self.company.id,
            'rfp_request_id': 'req-reap-running',
            'workspace_id': safe_ws.id,
            'document_version_id': ver.id,
            'state': 'running',
            'current_phase': 'legal_scan',
            'heartbeat_at': stale_ts,
        })
        waiting_gate = self.env['polo.rfp.orchestration'].create({
            'company_id': self.company.id,
            'rfp_request_id': 'req-reap-awaiting',
            'workspace_id': safe_ws.id,
            'document_version_id': ver.id,
            'state': 'awaiting_approval',
            'current_phase': 'awaiting_approval',
            'heartbeat_at': stale_ts,
        })
        paused_run = self.env['polo.rfp.orchestration'].create({
            'company_id': self.company.id,
            'rfp_request_id': 'req-reap-paused',
            'workspace_id': safe_ws.id,
            'document_version_id': ver.id,
            'state': 'paused',
            'current_phase': 'section_draft',
            'heartbeat_at': stale_ts,
        })

        reaped_count = self.env['polo.rfp.orchestration'].cron_reap_stuck_orchestrations(stale_minutes=30)
        self.assertGreaterEqual(reaped_count, 1)
        self.assertEqual(stale_running.state, 'failed')
        self.assertEqual(waiting_gate.state, 'awaiting_approval')
        self.assertEqual(paused_run.state, 'paused')
