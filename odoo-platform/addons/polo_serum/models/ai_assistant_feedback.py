# -*- coding: utf-8 -*-
from odoo import api, fields, models
from odoo.exceptions import ValidationError


class PoloAiAssistantFeedback(models.Model):
    _name = 'polo.ai.assistant.feedback'
    _description = 'AI Assistant Session Feedback'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'create_date desc, id desc'

    session_id = fields.Many2one(
        'polo.ai.assistant.session',
        string='AI Assistant Session',
        required=True,
        ondelete='cascade',
        index=True,
    )
    user_id = fields.Many2one(
        'res.users',
        string='Reviewer',
        required=True,
        default=lambda self: self.env.user,
        ondelete='cascade',
        index=True,
    )
    rating = fields.Integer(
        string='Rating (1-5)',
        required=True,
        default=5,
        index=True,
    )
    comment = fields.Text(string='Feedback Comment')
    action_type = fields.Selection(
        [
            ('thumbs_up', 'Thumbs Up'),
            ('thumbs_down', 'Thumbs Down'),
            ('accepted', 'Accepted'),
            ('edited', 'Edited'),
            ('dismissed', 'Dismissed'),
            ('flagged', 'Flagged'),
        ],
        string='Action Type',
        default='thumbs_up',
        index=True,
    )

    _sql_constraints = [
        (
            'polo_ai_assistant_feedback_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.constrains('rating')
    def _check_rating(self):
        for rec in self:
            if rec.rating not in (-1, 1, 2, 3, 4, 5):
                raise ValidationError(
                    'AI Assistant feedback rating must be 1-5 (or -1 for thumbs down).'
                )
