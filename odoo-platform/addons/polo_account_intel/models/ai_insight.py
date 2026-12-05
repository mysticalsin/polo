from odoo import api, fields, models
from odoo.exceptions import AccessError, ValidationError


class PoloAiInsight(models.Model):
    _name = 'polo.ai.insight'
    _description = 'Human-Gated AI Account & Deal Insight'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'create_date desc, id desc'

    partner_id = fields.Many2one(
        'res.partner',
        string='Account',
        ondelete='cascade',
        domain="[('is_company', '=', True)]",
        index=True,
    )
    lead_id = fields.Many2one(
        'crm.lead',
        string='Opportunity',
        ondelete='set null',
        index=True,
    )
    source = fields.Char(string='Source', required=True, default='polo_ai', index=True)
    kind = fields.Char(string='Insight Kind', required=True, default='account_signal', index=True)
    title = fields.Char(string='Title', required=True)
    body = fields.Text(string='Insight Body', required=True)
    confidence_bps = fields.Integer(string='Confidence (bps)', default=0)
    status = fields.Selection(
        [
            ('pending', 'Pending Human Review'),
            ('active', 'Active'),
            ('rejected', 'Rejected'),
        ],
        string='Status',
        required=True,
        default='pending',
        index=True,
    )
    reviewed_by_id = fields.Many2one('res.users', string='Reviewed By', readonly=True)
    reviewed_at = fields.Datetime(string='Reviewed At', readonly=True)
    review_note = fields.Text(string='Review Note')

    _sql_constraints = [
        (
            'polo_ai_insight_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.constrains('confidence_bps')
    def _check_confidence_bps(self):
        for rec in self:
            if rec.confidence_bps < 0 or rec.confidence_bps > 10000:
                raise ValidationError('confidence_bps must be between 0 and 10000.')

    @api.model_create_multi
    def create(self, vals_list):
        allow_migration = self.env.context.get('polo_migration_preserve_status', False)
        for vals in vals_list:
            requested_status = vals.get('status', 'pending')
            if requested_status != 'pending' and not allow_migration:
                raise ValidationError(
                    'AI insights must be created in pending status and require explicit human review before activation.'
                )
            vals.setdefault('status', 'pending')
        return super().create(vals_list)

    def _assert_human_actor(self):
        actor_type = self.env.context.get('polo_actor_type', 'human')
        if actor_type in ('api_key', 'agent', 'system', 'bot'):
            raise AccessError(
                'AI insight approval/rejection requires an authenticated human actor.'
            )
        user = self.env.user
        if not user or user._is_public() or user.id == self.env.ref('base.user_root').id:
            raise AccessError(
                'AI insight approval/rejection cannot be performed by public or automated system accounts.'
            )
        if not (
            user.has_group('polo_core.group_polo_user')
            or user.has_group('polo_core.group_polo_admin')
        ):
            raise AccessError(
                'You do not have sufficient Polo user permissions to review AI insights.'
            )

    def action_accept(self):
        self._assert_human_actor()
        now = fields.Datetime.now()
        for rec in self:
            if rec.status != 'pending':
                raise ValidationError(
                    f'Only pending AI insights can be accepted (current status: {rec.status}).'
                )
            rec.write({
                'status': 'active',
                'reviewed_by_id': self.env.user.id,
                'reviewed_at': now,
            })
            self.env['polo.audit.log'].sudo().record(
                rec.company_id.id,
                self.env.user.id,
                'ai_insight.accepted',
                rec._name,
                rec.id,
                legacy_uuid=rec.legacy_uuid,
                payload={'title': rec.title, 'source': rec.source},
            )
        return True

    def action_reject(self, note=None):
        self._assert_human_actor()
        now = fields.Datetime.now()
        for rec in self:
            if rec.status != 'pending':
                raise ValidationError(
                    f'Only pending AI insights can be rejected (current status: {rec.status}).'
                )
            vals = {
                'status': 'rejected',
                'reviewed_by_id': self.env.user.id,
                'reviewed_at': now,
            }
            if note is not None:
                vals['review_note'] = note
            rec.write(vals)
            self.env['polo.audit.log'].sudo().record(
                rec.company_id.id,
                self.env.user.id,
                'ai_insight.rejected',
                rec._name,
                rec.id,
                legacy_uuid=rec.legacy_uuid,
                payload={'title': rec.title, 'source': rec.source, 'note': note},
            )
        return True
