# -*- coding: utf-8 -*-
import json

from odoo import api, fields, models
from odoo.exceptions import AccessError, UserError, ValidationError

from odoo.addons.polo_core.models.mixins import assert_human_actor

from .adr0004_scorer import (
    score_evidence,
    value_hash_for,
    verify_verbatim_quote,
)
from .polo_rfp_requirement import ASSESSMENT_STATUSES

_BID_FACT_STATE_TOKEN = object()

BID_FACT_STATUSES = [
    ('PROPOSED', 'Proposed (Awaiting Human Decision)'),
    ('APPLIED', 'Applied (Accepted by Human)'),
    ('DISMISSED', 'Dismissed (Terminal — Blocked from Re-Proposal)'),
    ('SUPERSEDED', 'Superseded'),
]

BID_FACT_BANDS = [
    ('VERIFIED', 'VERIFIED (>= 0.85 + Primary)'),
    ('PROBABLE', 'PROBABLE (>= 0.55)'),
    ('POSSIBLE', 'POSSIBLE (>= 0.30 / Contradiction Hold)'),
]

IMMUTABLE_FACT_FIELDS = frozenset({
    'claim',
    'verdict',
    'value_hash',
    'score_bps',
    'band',
    'evidence_kinds_json',
    'produced_by_agent_key',
    'subject_type',
    'subject_legacy_uuid',
    'company_id',
})


class PoloBidFact(models.Model):
    _name = 'polo.bid.fact'
    _description = 'Polo Immutable Propose-Only BidFact Claim Ledger (ADR-0003 & ADR-0004)'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'create_date desc, id desc'

    workspace_id = fields.Many2one(
        'polo.bid.workspace',
        string='Bid Workspace',
        ondelete='cascade',
        index=True,
    )
    lead_id = fields.Many2one(
        'crm.lead',
        string='Opportunity',
        ondelete='set null',
        index=True,
    )
    compliance_row_id = fields.Many2one(
        'polo.compliance.row',
        string='Compliance Matrix Row',
        ondelete='cascade',
        index=True,
    )
    requirement_id = fields.Many2one(
        'polo.rfp.requirement',
        string='Requirement',
        ondelete='cascade',
        index=True,
    )
    subject_type = fields.Selection(
        selection=[
            ('matrix_row', 'Compliance Matrix Row'),
            ('requirement', 'Requirement'),
        ],
        string='Subject Type',
        required=True,
        default='matrix_row',
        index=True,
    )
    subject_legacy_uuid = fields.Char(string='Subject Legacy UUID', size=36, index=True)
    claim = fields.Text(string='Proposed Claim / Answer', required=True)
    verdict = fields.Selection(
        selection=[
            ('COMPLIANT', 'Compliant'),
            ('PARTIAL', 'Partially Compliant'),
            ('NON_COMPLIANT', 'Non-Compliant'),
            ('NOT_APPLICABLE', 'Not Applicable'),
        ],
        string='Proposed Verdict',
        default='COMPLIANT',
    )
    # Fixes ADR-0004 legacy defect: explicitly persists evidence_kinds[] on BidFact!
    evidence_kinds_json = fields.Text(
        string='Evidence Kinds (JSON Array)',
        required=True,
        default='[]',
    )
    value_hash = fields.Char(
        string='Normalized Claim SHA-256 Hash',
        size=64,
        required=True,
        index=True,
    )
    score_bps = fields.Integer(string='Confidence Score (bps 0-9900)', required=True)
    band = fields.Selection(
        selection=BID_FACT_BANDS,
        string='Evidence Band',
        required=True,
        index=True,
    )
    assessment_status = fields.Selection(
        selection=ASSESSMENT_STATUSES,
        string='Assessment Status',
        required=True,
        default='ASSESSED',
    )
    rationale = fields.Text(string='Deterministic Evidence Rationale')
    status = fields.Selection(
        selection=BID_FACT_STATUSES,
        string='Ledger Status',
        required=True,
        default='PROPOSED',
        index=True,
    )
    produced_by_agent_key = fields.Char(
        string='Produced By Agent Key',
        required=True,
        default='rfp-compliance-proposer',
        index=True,
    )
    superseded_by_id = fields.Many2one(
        'polo.bid.fact',
        string='Superseded By',
        ondelete='set null',
        index=True,
    )
    decided_by_id = fields.Many2one('res.users', string='Decided By', readonly=True)
    decided_at = fields.Datetime(string='Decided At', readonly=True)
    citation_ids = fields.One2many('polo.bid.fact.citation', 'bid_fact_id', string='Verified Citations')
    decision_ids = fields.One2many('polo.bid.fact.decision', 'bid_fact_id', string='Calibration Decisions')

    def init(self):
        super().init()
        self.env.cr.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_polo_bid_fact_co_status_score
                ON polo_bid_fact (company_id, status, score_bps DESC, id DESC);
            CREATE INDEX IF NOT EXISTS idx_polo_bid_fact_co_row_hash
                ON polo_bid_fact (company_id, compliance_row_id, value_hash)
                WHERE status IN ('DISMISSED', 'APPLIED');
            """
        )

    def get_evidence_kinds(self):
        self.ensure_one()
        try:
            parsed = json.loads(self.evidence_kinds_json or '[]')
            return parsed if isinstance(parsed, list) else []
        except (ValueError, TypeError):
            return []

    def _assert_human_decision_actor(self):
        assert_human_actor(
            self.env,
            'ADR-0003 violation: BidFact accept/dismiss decisions require a human reviewer.',
        )

    def write(self, vals):
        # Enforce claim ledger immutability + state-machine transition guard + DISMISSED terminal state!
        forbidden = IMMUTABLE_FACT_FIELDS.intersection(vals.keys())
        is_etl = self.env.su and self.env.context.get('polo_etl_mode')
        is_internal = self.env.context.get('_polo_bidfact_token') is _BID_FACT_STATE_TOKEN
        if forbidden and not is_etl:
            raise AccessError(
                f'polo.bid.fact is immutable; cannot modify fields: {sorted(forbidden)}.'
            )
        if 'status' in vals:
            for rec in self:
                if rec.status == 'DISMISSED' and vals['status'] != 'DISMISSED':
                    raise ValidationError(
                        'DISMISSED is terminal on polo.bid.fact and cannot transition to another status.'
                    )
            if not is_internal and not is_etl:
                raise AccessError(
                    'ADR-0003 violation: polo.bid.fact status transitions must go through '
                    'accept_fact() or dismiss_fact(), never direct write().'
                )
        return super().write(vals)

    def unlink(self):
        raise AccessError('polo.bid.fact is an immutable claim ledger and cannot be deleted.')

    @api.model
    def propose_fact(
        self,
        claim,
        evidence,
        compliance_row=None,
        requirement=None,
        verdict='COMPLIANT',
        produced_by_agent_key='rfp-compliance-proposer',
        citations=None,
        company_id=None,
    ):
        """Propose a BidFact through ADR-0003 & ADR-0004 gates.

        Gates enforced:
          1. Non-empty claim.
          2. Noisy-OR evidence score >= 0.30 (band != None), scored via Rust/Python ADR-0004 engine.
          3. Verbatim citation verification (>= 12 chars present in source chunk).
          4. Never re-propose a value_hash previously DISMISSED by a human for this subject.
          5. No-op returning existing fact if identical value_hash is already APPLIED.
          6. Always lands PROPOSED (never auto-applies, even for VERIFIED band!).
        """
        cleaned_claim = (claim or '').strip()
        if not cleaned_claim:
            raise ValidationError('Cannot propose an empty BidFact claim.')

        scored = score_evidence(evidence)
        if not scored.get('band'):
            raise ValidationError(
                f"Evidence below POSSIBLE floor (score={scored.get('score', 0):.4f}); claim refused."
            )

        val_hash = value_hash_for(cleaned_claim)
        row_rec = compliance_row if compliance_row else self.env['polo.compliance.row']
        req_rec = requirement if requirement else (row_rec.requirement_id if row_rec else self.env['polo.rfp.requirement'])

        if row_rec:
            subject_type = 'matrix_row'
            subject_uuid = row_rec.legacy_uuid
            comp_id = company_id or row_rec.company_id.id
            lead_id = row_rec.lead_id.id or False
            workspace_id = row_rec.workspace_id.id or False
            subject_domain = [
                ('company_id', '=', comp_id),
                ('compliance_row_id', '=', row_rec.id),
                ('value_hash', '=', val_hash),
            ]
        elif req_rec:
            subject_type = 'requirement'
            subject_uuid = req_rec.legacy_uuid
            comp_id = company_id or req_rec.company_id.id
            lead_id = req_rec.lead_id.id or False
            workspace_id = req_rec.workspace_id.id or False
            subject_domain = [
                ('company_id', '=', comp_id),
                ('requirement_id', '=', req_rec.id),
                ('value_hash', '=', val_hash),
            ]
        else:
            raise ValidationError('propose_fact requires either compliance_row or requirement.')

        # Gate 4: Block re-proposal if human previously DISMISSED this normalized value_hash!
        dismissed_prior = self.sudo().search(subject_domain + [('status', '=', 'DISMISSED')], limit=1)
        if dismissed_prior:
            raise ValidationError(
                f'Refused (ADR-0003): Claim value_hash={val_hash[:12]} was previously DISMISSED '
                f'by a human reviewer and cannot be re-proposed.'
            )

        # Gate 5: If identical value_hash is already APPLIED, no-op returning existing record.
        applied_prior = self.sudo().search(subject_domain + [('status', '=', 'APPLIED')], limit=1)
        if applied_prior:
            return applied_prior

        # Verify all citations verbatim against source chunks before persisting!
        verified_citations = []
        Chunk = self.env['polo.source.chunk']
        for cit in citations or []:
            chunk = cit.get('source_chunk') or Chunk.browse(cit.get('source_chunk_id'))
            if not chunk or not chunk.exists():
                raise ValidationError('Citation references missing source chunk.')
            if chunk.company_id.id != comp_id:
                raise AccessError('Cross-tenant citation source chunk reference is strictly forbidden.')
            ok, reason = verify_verbatim_quote(cit.get('quote'), chunk.text)
            if not ok:
                raise ValidationError(f'Citation rejected ({reason}): quote not found verbatim in source chunk.')
            verified_citations.append({
                'company_id': comp_id,
                'source_chunk_id': chunk.id,
                'page_start': cit.get('page_start') if cit.get('page_start') is not None else chunk.page_start,
                'page_end': cit.get('page_end') if cit.get('page_end') is not None else chunk.page_end,
                'quote': cit['quote'].strip(),
                'evidence_kind': cit.get('evidence_kind') or (scored['evidence_kinds'][0] if scored['evidence_kinds'] else ''),
            })

        fact = self.create({
            'company_id': comp_id,
            'workspace_id': workspace_id,
            'lead_id': lead_id,
            'compliance_row_id': row_rec.id or False,
            'requirement_id': req_rec.id or False,
            'subject_type': subject_type,
            'subject_legacy_uuid': subject_uuid,
            'claim': cleaned_claim,
            'verdict': verdict,
            'evidence_kinds_json': json.dumps(scored['evidence_kinds']),
            'value_hash': val_hash,
            'score_bps': scored['score_bps'],
            'band': scored['band'],
            'assessment_status': 'ASSESSED',
            'rationale': scored['rationale'],
            'status': 'PROPOSED',  # ADR-0003: ALWAYS PROPOSED, NEVER auto-applied!
            'produced_by_agent_key': produced_by_agent_key,
        })

        if verified_citations:
            for cit_vals in verified_citations:
                cit_vals['bid_fact_id'] = fact.id
            self.env['polo.bid.fact.citation'].create(verified_citations)

        return fact

    def accept_fact(self, expected_row_write_date=None):
        """Human-only promotion: PROPOSED -> APPLIED, supersedes prior APPLIED, checks concurrency,
        writes polo.bid.fact.decision with populated evidence_kinds_json, and promotes to compliance row.
        """
        self.ensure_one()
        self._assert_human_decision_actor()

        # Lock this BidFact row for concurrency safety
        self.env.cr.execute(
            'SELECT status FROM polo_bid_fact WHERE id = %s FOR UPDATE',
            (self.id,),
        )
        row = self.env.cr.fetchone()
        current_status = row[0] if row else self.status
        if current_status != 'PROPOSED':
            raise UserError(
                f"Cannot accept BidFact in status '{current_status}'; only PROPOSED facts may be accepted."
            )

        # Optimistic concurrency guard on linked compliance row
        comp_row = self.compliance_row_id
        if comp_row:
            if expected_row_write_date and comp_row.write_date != expected_row_write_date:
                raise UserError(
                    'Conflict (409): Compliance matrix row was modified concurrently since loaded.'
                )
            if comp_row.last_human_edit_at and self.create_date and comp_row.last_human_edit_at > self.create_date:
                raise UserError(
                    'Conflict (409): A human edited the compliance matrix row after this BidFact was proposed.'
                )

        now = fields.Datetime.now()

        # Supersede any prior APPLIED fact for the same subject
        prior_domain = [
            ('company_id', '=', self.company_id.id),
            ('status', '=', 'APPLIED'),
            ('id', '!=', self.id),
        ]
        if comp_row:
            prior_domain.append(('compliance_row_id', '=', comp_row.id))
        elif self.requirement_id:
            prior_domain.append(('requirement_id', '=', self.requirement_id.id))

        prior_applied = self.sudo().search(prior_domain)
        if prior_applied:
            prior_applied.with_context(_polo_bidfact_token=_BID_FACT_STATE_TOKEN).write({
                'status': 'SUPERSEDED',
                'superseded_by_id': self.id,
            })

        self.with_context(_polo_bidfact_token=_BID_FACT_STATE_TOKEN).write({
            'status': 'APPLIED',
            'decided_by_id': self.env.user.id,
            'decided_at': now,
        })

        # Promote onto compliance matrix row under polo_bidfact_apply context
        if comp_row:
            comp_row.with_context(polo_bidfact_apply=True).write({
                'answer_draft': self.claim,
                'response_status': self.verdict or 'COMPLIANT',
                'confidence_bps': self.score_bps,
                'assessment_status': 'ASSESSED',
                'evidence_json': self.evidence_kinds_json,
                'status': 'ready_for_review',
            })

        # Append human calibration decision WITH populated evidence_kinds_json (ADR-0004 fix!)
        decision = self.env['polo.bid.fact.decision'].create({
            'company_id': self.company_id.id,
            'bid_fact_id': self.id,
            'decision': 'accept',
            'decided_by_id': self.env.user.id,
            'evidence_kinds_json': self.evidence_kinds_json,
            'score_bps': self.score_bps,
            'band': self.band,
        })

        self.env['polo.audit.log'].record(
            company_id=self.company_id.id,
            actor_user_id=self.env.user.id,
            action='bid_fact.accepted',
            model_name='polo.bid.fact',
            res_id=self.id,
            legacy_uuid=self.legacy_uuid,
            payload={
                'superseded_ids': prior_applied.ids,
                'evidence_kinds': self.get_evidence_kinds(),
                'score_bps': self.score_bps,
                'band': self.band,
            },
        )
        return decision

    def dismiss_fact(self, reason=None):
        """Human-only terminal dismissal: PROPOSED -> DISMISSED + blocks future re-proposal by value_hash."""
        self.ensure_one()
        self._assert_human_decision_actor()

        if self.status == 'DISMISSED':
            raise UserError('BidFact is already DISMISSED.')

        now = fields.Datetime.now()
        self.with_context(_polo_bidfact_token=_BID_FACT_STATE_TOKEN).write({
            'status': 'DISMISSED',
            'decided_by_id': self.env.user.id,
            'decided_at': now,
        })

        decision = self.env['polo.bid.fact.decision'].create({
            'company_id': self.company_id.id,
            'bid_fact_id': self.id,
            'decision': 'dismiss',
            'decided_by_id': self.env.user.id,
            'evidence_kinds_json': self.evidence_kinds_json,
            'score_bps': self.score_bps,
            'band': self.band,
            'notes': reason or False,
        })

        self.env['polo.audit.log'].record(
            company_id=self.company_id.id,
            actor_user_id=self.env.user.id,
            action='bid_fact.dismissed',
            model_name='polo.bid.fact',
            res_id=self.id,
            legacy_uuid=self.legacy_uuid,
            payload={
                'value_hash': self.value_hash,
                'evidence_kinds': self.get_evidence_kinds(),
                'reason': reason,
            },
        )
        return decision


class PoloBidFactCitation(models.Model):
    _name = 'polo.bid.fact.citation'
    _description = 'Polo Immutable Verbatim BidFact Citation'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'page_start asc, id asc'

    bid_fact_id = fields.Many2one(
        'polo.bid.fact',
        string='Bid Fact',
        required=True,
        ondelete='cascade',
        index=True,
    )
    source_chunk_id = fields.Many2one(
        'polo.source.chunk',
        string='Source Chunk',
        required=True,
        ondelete='cascade',
        index=True,
    )
    page_start = fields.Integer(string='Start Page')
    page_end = fields.Integer(string='End Page')
    quote = fields.Text(string='Verbatim Quote', required=True)
    evidence_kind = fields.Char(string='Evidence Kind')

    def write(self, vals):
        raise AccessError('polo.bid.fact.citation is immutable.')

    def unlink(self):
        raise AccessError('polo.bid.fact.citation is immutable.')


class PoloBidFactDecision(models.Model):
    _name = 'polo.bid.fact.decision'
    _description = 'Polo Append-Only Human BidFact Calibration Decision'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'create_date desc, id desc'

    bid_fact_id = fields.Many2one(
        'polo.bid.fact',
        string='Bid Fact',
        required=True,
        ondelete='restrict',
        index=True,
    )
    decision = fields.Selection(
        selection=[
            ('accept', 'Accept'),
            ('dismiss', 'Dismiss'),
        ],
        string='Human Decision',
        required=True,
        index=True,
    )
    decided_by_id = fields.Many2one(
        'res.users',
        string='Reviewed By',
        required=True,
        default=lambda self: self.env.user,
        ondelete='restrict',
    )
    evidence_kinds_json = fields.Text(
        string='Evidence Kinds Snapshot (JSON)',
        required=True,
        default='[]',
    )
    score_bps = fields.Integer(string='Score at Decision (bps)')
    band = fields.Selection(selection=BID_FACT_BANDS, string='Band at Decision')
    notes = fields.Text(string='Decision Notes')

    def init(self):
        super().init()
        self.env.cr.execute(
            """
            CREATE OR REPLACE FUNCTION polo_bid_fact_decision_immutable_fn()
            RETURNS TRIGGER AS $$
            BEGIN
                RAISE EXCEPTION
                    'polo_bid_fact_decision is strictly append-only; % is prohibited', TG_OP
                    USING ERRCODE = '42501';
            END;
            $$ LANGUAGE plpgsql;

            DROP TRIGGER IF EXISTS polo_bid_fact_decision_immutable_trg ON polo_bid_fact_decision;
            CREATE TRIGGER polo_bid_fact_decision_immutable_trg
                BEFORE UPDATE OR DELETE OR TRUNCATE ON polo_bid_fact_decision
                FOR EACH STATEMENT
                EXECUTE FUNCTION polo_bid_fact_decision_immutable_fn();
            ALTER TABLE polo_bid_fact_decision ENABLE ALWAYS TRIGGER polo_bid_fact_decision_immutable_trg;
            """
        )

    def write(self, vals):
        raise AccessError('polo.bid.fact.decision is an append-only calibration log.')

    def unlink(self):
        raise AccessError('polo.bid.fact.decision cannot be deleted.')
