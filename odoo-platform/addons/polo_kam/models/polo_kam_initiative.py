# -*- coding: utf-8 -*-
from odoo import api, fields, models
from odoo.exceptions import UserError, ValidationError

from odoo.addons.polo_core.models.fields_ext import (
    BigIntField,
    micros_to_monetary,
    monetary_to_micros,
)

INITIATIVE_STAGES = [
    ('initiative', '1. Initiative'),
    ('lead', '2. Qualified Lead'),
    ('opportunity', '3. Converted Opportunity'),
    ('dropped', 'Dropped'),
]

# Strict 4-stage transition graph: initiative -> lead -> opportunity | dropped.
ALLOWED_TRANSITIONS = {
    'initiative': frozenset({'lead', 'dropped'}),
    'lead': frozenset({'opportunity', 'dropped'}),
    'opportunity': frozenset(),  # terminal
    'dropped': frozenset(),      # terminal
}


class PoloKamInitiative(models.Model):
    _name = 'polo.kam.initiative'
    _description = 'Polo KAM 4-Stage Account Initiative'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin', 'mail.thread', 'mail.activity.mixin']
    _order = 'last_activity_at desc, id desc'

    ALLOWED_TRANSITIONS = ALLOWED_TRANSITIONS

    partner_id = fields.Many2one(
        'res.partner',
        string='Key Account',
        required=True,
        ondelete='cascade',
        index=True,
    )
    session_id = fields.Many2one(
        'polo.kam.session',
        string='Origin Session',
        ondelete='set null',
        index=True,
    )
    title = fields.Char(string='Initiative Title', required=True, tracking=True, index=True)
    description = fields.Text(string='Description')
    stage = fields.Selection(
        selection=INITIATIVE_STAGES,
        string='Stage',
        required=True,
        default='initiative',
        tracking=True,
        index=True,
    )
    owner_id = fields.Many2one(
        'res.users',
        string='Owner',
        default=lambda self: self.env.user,
        tracking=True,
        index=True,
    )
    priority = fields.Selection(
        selection=[
            ('low', 'Low'),
            ('medium', 'Medium'),
            ('high', 'High'),
            ('critical', 'Critical'),
        ],
        string='Priority',
        default='medium',
        required=True,
    )
    currency_id = fields.Many2one(
        'res.currency',
        string='Currency',
        default=lambda self: self.env.company.currency_id,
    )
    estimated_value_micros = BigIntField(string='Estimated Value (Micros, 64-bit)', default=0)
    estimated_value = fields.Monetary(
        string='Estimated Value',
        currency_field='currency_id',
        compute='_compute_estimated_value',
        inverse='_inverse_estimated_value',
        store=True,
    )
    last_activity_at = fields.Datetime(
        string='Last Activity At',
        default=fields.Datetime.now,
        index=True,
    )
    dropped_reason = fields.Text(string='Dropped Reason')
    converted_lead_id = fields.Many2one(
        'crm.lead',
        string='Converted CRM Opportunity',
        readonly=True,
        copy=False,
        index=True,
    )
    created_by_id = fields.Many2one(
        'res.users',
        string='Created By',
        default=lambda self: self.env.user,
    )
    handoff_ids = fields.One2many('polo.kam.handoff', 'initiative_id', string='ABC/OM Handoff')
    task_ids = fields.One2many('project.task', 'kam_initiative_id', string='KAM Tasks')

    def init(self):
        super().init()
        self.env.cr.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_polo_kam_init_co_stage_act
                ON polo_kam_initiative (company_id, stage, last_activity_at DESC, id DESC)
                WHERE active = TRUE;
            """
        )

    @api.depends('estimated_value_micros')
    def _compute_estimated_value(self):
        for rec in self:
            rec.estimated_value = micros_to_monetary(rec.estimated_value_micros)

    def _inverse_estimated_value(self):
        for rec in self:
            rec.estimated_value_micros = monetary_to_micros(rec.estimated_value)

    @api.constrains('stage', 'dropped_reason')
    def _check_dropped_reason_required(self):
        for rec in self:
            if rec.stage == 'dropped' and not (rec.dropped_reason or '').strip():
                raise ValidationError(
                    'A non-empty dropped_reason is required when dropping a KAM initiative.'
                )

    def write(self, vals):
        vals = dict(vals)
        if 'stage' in vals and not (self.env.su and self.env.context.get('polo_etl_mode')):
            target_stage = vals['stage']
            for rec in self:
                if target_stage == rec.stage:
                    continue
                allowed = ALLOWED_TRANSITIONS.get(rec.stage, frozenset())
                if target_stage not in allowed:
                    raise ValidationError(
                        f"Illegal KAM initiative transition from '{rec.stage}' to '{target_stage}'. "
                        f'Allowed next stages: {sorted(allowed) or "none (terminal)"}.'
                    )
                if target_stage == 'opportunity' and not self.env.context.get('polo_kam_transition_verified'):
                    raise UserError(
                        "Transition to 'opportunity' must use transition_stage('opportunity') "
                        'to atomically mint crm.lead and polo.kam.handoff.'
                    )
            vals.setdefault('last_activity_at', fields.Datetime.now())
        return super().write(vals)

    def transition_stage(self, target_stage, expected_stage=None, dropped_reason=None):
        """Atomically transition initiative stage with SELECT ... FOR UPDATE & optimistic check.

        On `lead -> opportunity`: atomically mints `crm.lead (type='opportunity')` + 1:1
        `polo.kam.handoff (status='draft')` inside a single DB transaction!
        """
        self.ensure_one()
        if target_stage not in dict(INITIATIVE_STAGES):
            raise ValidationError(f"Unknown KAM initiative stage: '{target_stage}'.")

        with self.env.cr.savepoint():
            self.env.cr.execute(
                'SELECT stage, converted_lead_id FROM polo_kam_initiative WHERE id = %s FOR UPDATE',
                (self.id,),
            )
            row = self.env.cr.fetchone()
            if not row:
                raise UserError('KAM initiative not found.')

            current_stage, existing_opp_id = row
            if expected_stage is not None and current_stage != expected_stage:
                raise UserError(
                    f"Optimistic concurrency conflict (409): expected stage '{expected_stage}', "
                    f"but database stage is '{current_stage}'."
                )

            allowed = ALLOWED_TRANSITIONS.get(current_stage, frozenset())
            if target_stage not in allowed:
                raise ValidationError(
                    f"Illegal KAM initiative transition from '{current_stage}' to '{target_stage}'. "
                    f'Allowed transitions: {sorted(allowed) or "none (terminal)"}.'
                )

            now = fields.Datetime.now()

            if target_stage == 'dropped':
                reason = (dropped_reason or self.dropped_reason or '').strip()
                if not reason:
                    raise ValidationError(
                        'A non-empty dropped_reason is required when dropping a KAM initiative.'
                    )
                self.with_context(polo_kam_transition_verified=True).write({
                    'stage': 'dropped',
                    'dropped_reason': reason,
                    'last_activity_at': now,
                })
                self.env['polo.audit.log'].record(
                    company_id=self.company_id.id,
                    actor_user_id=self.env.user.id,
                    action='kam_initiative.dropped',
                    model_name='polo.kam.initiative',
                    res_id=self.id,
                    legacy_uuid=self.legacy_uuid,
                    payload={'from_stage': current_stage, 'dropped_reason': reason},
                )
                return {'initiative': self, 'opportunity': None, 'handoff': None}

            if target_stage == 'lead':
                self.with_context(polo_kam_transition_verified=True).write({
                    'stage': 'lead',
                    'last_activity_at': now,
                })
                self.env['polo.audit.log'].record(
                    company_id=self.company_id.id,
                    actor_user_id=self.env.user.id,
                    action='kam_initiative.promoted_to_lead',
                    model_name='polo.kam.initiative',
                    res_id=self.id,
                    legacy_uuid=self.legacy_uuid,
                    payload={'from_stage': current_stage, 'to_stage': 'lead'},
                )
                return {'initiative': self, 'opportunity': None, 'handoff': None}

            # target_stage == 'opportunity': atomic mint of crm.lead + 1:1 polo.kam.handoff!
            if existing_opp_id:
                raise UserError('Conflict (409): KAM initiative was already converted to an opportunity.')

            stage_co_domain = ['|', ('company_id', '=', self.company_id.id), ('company_id', '=', False)]
            s1_stage = self.env['crm.stage'].search(
                [('stage_key', '=', 's1_ongoing')] + stage_co_domain,
                order='company_id asc, sequence asc',
                limit=1,
            )
            if not s1_stage:
                s1_stage = self.env['crm.stage'].search(
                    [('stage_key', '=', 's1_lead')] + stage_co_domain,
                    order='company_id asc, sequence asc',
                    limit=1,
                )

            opportunity = self.env['crm.lead'].with_company(self.company_id).create({
                'name': self.title,
                'type': 'opportunity',
                'company_id': self.company_id.id,
                'partner_id': self.partner_id.id,
                'user_id': self.owner_id.id or self.env.user.id,
                'stage_id': s1_stage.id if s1_stage else False,
                'value_micros': self.estimated_value_micros,
                'lead_priority': self.priority,
                'description': self.description or False,
            })

            self.with_context(polo_kam_transition_verified=True).write({
                'stage': 'opportunity',
                'converted_lead_id': opportunity.id,
                'last_activity_at': now,
            })

            Handoff = self.env['polo.kam.handoff'].with_company(self.company_id)
            handoff = Handoff.create({
                'company_id': self.company_id.id,
                'partner_id': self.partner_id.id,
                'initiative_id': self.id,
                'lead_id': opportunity.id,
                'status': 'draft',
                'target_system': 'abc_om',
                'created_by_id': self.env.user.id,
            })
            handoff.write({'export_payload_json': handoff.build_abc_payload_json()})

            self.env['polo.audit.log'].record(
                company_id=self.company_id.id,
                actor_user_id=self.env.user.id,
                action='kam_initiative.converted_to_opportunity',
                model_name='polo.kam.initiative',
                res_id=self.id,
                legacy_uuid=self.legacy_uuid,
                payload={
                    'opportunity_id': opportunity.id,
                    'opportunity_uuid': opportunity.legacy_uuid,
                    'opp_code': opportunity.opp_code,
                    'handoff_id': handoff.id,
                    'handoff_uuid': handoff.legacy_uuid,
                    'estimated_value_micros': self.estimated_value_micros,
                },
            )
            return {
                'initiative': self,
                'opportunity': opportunity,
                'handoff': handoff,
            }

    def action_promote_to_lead(self):
        for rec in self:
            rec.transition_stage('lead', expected_stage='initiative')
        return True

    def action_convert_to_opportunity(self):
        for rec in self:
            rec.transition_stage('opportunity', expected_stage='lead')
        return True
