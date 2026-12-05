from odoo import api, fields, models
from odoo.exceptions import ValidationError


class PoloServiceCase(models.Model):
    _name = 'polo.service.case'
    _description = 'Service Desk Support Case'
    _inherit = [
        'polo.legacy.uuid.mixin',
        'polo.soft.delete.mixin',
        'mail.thread',
        'mail.activity.mixin',
    ]
    _order = 'priority desc, sla_deadline asc, id desc'

    name = fields.Char(string='Subject', required=True, tracking=True)
    case_number = fields.Char(
        string='Case Number',
        required=True,
        readonly=True,
        copy=False,
        default='New',
        index=True,
    )
    partner_id = fields.Many2one(
        'res.partner',
        string='Account',
        required=True,
        ondelete='cascade',
        tracking=True,
        index=True,
    )
    lead_id = fields.Many2one(
        'crm.lead',
        string='Related Opportunity',
        ondelete='set null',
        index=True,
    )
    assignee_id = fields.Many2one(
        'res.users',
        string='Assignee',
        tracking=True,
        index=True,
    )
    priority = fields.Selection(
        [
            ('low', 'Low'),
            ('medium', 'Medium'),
            ('high', 'High'),
            ('critical', 'Critical'),
        ],
        string='Priority',
        required=True,
        default='medium',
        tracking=True,
        index=True,
    )
    status = fields.Selection(
        [
            ('new', 'New'),
            ('in_progress', 'In Progress'),
            ('waiting', 'Waiting'),
            ('resolved', 'Resolved'),
            ('closed', 'Closed'),
        ],
        string='Status',
        required=True,
        default='new',
        tracking=True,
        index=True,
    )
    sla_deadline = fields.Datetime(string='SLA Deadline', tracking=True, index=True)
    is_sla_breached = fields.Boolean(
        string='SLA Breached',
        compute='_compute_is_sla_breached',
    )
    csat_score = fields.Integer(string='CSAT Score (1-5)', tracking=True)
    description = fields.Text(string='Description')
    resolved_at = fields.Datetime(string='Resolved At', readonly=True)
    closed_at = fields.Datetime(string='Closed At', readonly=True)

    _sql_constraints = [
        (
            'polo_service_case_number_company_uniq',
            'unique(company_id, case_number)',
            'Service case number must be unique per company.',
        ),
        (
            'polo_service_case_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.depends('sla_deadline', 'status')
    def _compute_is_sla_breached(self):
        now = fields.Datetime.now()
        for rec in self:
            rec.is_sla_breached = bool(
                rec.sla_deadline
                and rec.status not in ('resolved', 'closed')
                and rec.sla_deadline < now
            )

    @api.constrains('csat_score')
    def _check_csat_score(self):
        for rec in self:
            if rec.csat_score and (rec.csat_score < 1 or rec.csat_score > 5):
                raise ValidationError('csat_score must be between 1 and 5.')

    @api.model_create_multi
    def create(self, vals_list):
        seq_model = self.env['ir.sequence'].sudo()
        for vals in vals_list:
            if not vals.get('case_number') or vals['case_number'] == 'New':
                company_id = vals.get('company_id') or self.env.company.id
                vals['case_number'] = (
                    seq_model.with_company(company_id).next_by_code('polo.service.case')
                    or 'CASE-00001'
                )
        return super().create(vals_list)

    def action_resolve(self):
        now = fields.Datetime.now()
        for rec in self:
            rec.write({'status': 'resolved', 'resolved_at': now})
            self.env['polo.audit.log'].sudo().record(
                rec.company_id.id,
                self.env.user.id,
                'service_case.resolved',
                rec._name,
                rec.id,
                legacy_uuid=rec.legacy_uuid,
                payload={'case_number': rec.case_number},
            )
        return True

    def action_close(self):
        now = fields.Datetime.now()
        for rec in self:
            vals = {'status': 'closed', 'closed_at': now}
            if not rec.resolved_at:
                vals['resolved_at'] = now
            rec.write(vals)
            self.env['polo.audit.log'].sudo().record(
                rec.company_id.id,
                self.env.user.id,
                'service_case.closed',
                rec._name,
                rec.id,
                legacy_uuid=rec.legacy_uuid,
                payload={'case_number': rec.case_number},
            )
        return True
