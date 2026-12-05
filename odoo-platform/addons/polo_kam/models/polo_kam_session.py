# -*- coding: utf-8 -*-
import json

from odoo import api, fields, models
from odoo.exceptions import AccessError, UserError, ValidationError

KAM_SESSION_SOURCES = [
    ('manual_paste', 'Manual Paste'),
    ('manual_upload', 'Manual Upload'),
    ('sharepoint_pull', 'SharePoint Pull'),
    ('call_recording', 'Call Recording'),
    ('dust_push', 'Dust AI Push'),
]

KAM_DRAFT_STATUSES = [
    ('pending', 'Pending Human Review'),
    ('approved', 'Approved & Committed'),
    ('rejected', 'Rejected'),
]


class PoloKamSession(models.Model):
    _name = 'polo.kam.session'
    _description = 'Polo KAM Account Workshop / Transcript Session'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'held_at desc, id desc'

    partner_id = fields.Many2one(
        'res.partner',
        string='Key Account',
        required=True,
        ondelete='cascade',
        index=True,
    )
    title = fields.Char(string='Session Title', required=True)
    held_at = fields.Datetime(string='Held At', required=True, default=fields.Datetime.now, index=True)
    source_type = fields.Selection(
        selection=KAM_SESSION_SOURCES,
        string='Source Type',
        required=True,
        default='manual_paste',
        index=True,
    )
    source_ref = fields.Char(string='Source Reference / URL')
    attendees_json = fields.Text(string='Attendees (JSON)', default='[]')
    consultant_ids = fields.Many2many(
        'polo.kam.consultant',
        'polo_kam_session_consultant_rel',
        'session_id',
        'consultant_id',
        string='Participating Consultants',
    )
    transcript_text = fields.Text(string='Raw Transcript Text')
    transcript_structured_json = fields.Text(string='Structured Transcript (JSON)')
    ai_note_json = fields.Text(string='Committed AI Summary Note (JSON)')
    ai_note_status = fields.Selection(
        selection=KAM_DRAFT_STATUSES,
        string='AI Note Status',
        default='pending',
        required=True,
        index=True,
    )
    committed_at = fields.Datetime(string='Committed At', readonly=True)
    created_by_id = fields.Many2one(
        'res.users',
        string='Created By',
        default=lambda self: self.env.user,
    )
    draft_ids = fields.One2many('polo.kam.session.draft', 'session_id', string='Staging Drafts')
    initiative_ids = fields.One2many('polo.kam.initiative', 'session_id', string='Linked Initiatives')


class PoloKamSessionDraft(models.Model):
    _name = 'polo.kam.session.draft'
    _description = 'Polo Human-Gated KAM Session Staging Draft'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'create_date desc, id desc'

    partner_id = fields.Many2one(
        'res.partner',
        string='Key Account',
        required=True,
        ondelete='cascade',
        index=True,
    )
    session_id = fields.Many2one(
        'polo.kam.session',
        string='KAM Session',
        required=True,
        ondelete='cascade',
        index=True,
    )
    status = fields.Selection(
        selection=KAM_DRAFT_STATUSES,
        string='Draft Status',
        required=True,
        default='pending',
        index=True,
    )
    source = fields.Char(string='Draft Producer', default='dust_agent')
    note_draft_json = fields.Text(string='Draft Note Payload (JSON)', default='{}')
    task_drafts_json = fields.Text(string='Draft Tasks (JSON Array)', default='[]')
    initiative_drafts_json = fields.Text(string='Draft Initiatives (JSON Array)', default='[]')
    low_confidence_json = fields.Text(string='Low-Confidence Flags (JSON)', default='[]')
    confidence_bps = fields.Integer(string='Overall Confidence (bps 0-10000)')
    warnings_json = fields.Text(string='Warnings (JSON)', default='[]')
    created_by_id = fields.Many2one(
        'res.users',
        string='Created By',
        default=lambda self: self.env.user,
    )
    reviewed_by_id = fields.Many2one('res.users', string='Reviewed By', readonly=True)
    reviewed_at = fields.Datetime(string='Reviewed At', readonly=True)

    def _assert_human_kam_reviewer(self):
        """Strictly forbid non-human/API/MCP actors from approving or rejecting KAM drafts."""
        if (
            self.env.context.get('polo_actor_type') == 'api'
            or self.env.context.get('polo_api_key_id')
            or self.env.context.get('polo_mcp_session_id')
            or self.env.user._is_public()
        ):
            raise AccessError(
                'KAM draft approval is strictly human-only; API keys and MCP agents cannot self-approve drafts.'
            )
        if not (
            self.env.su
            or self.env.user.has_group('polo_core.group_polo_kam')
            or self.env.user.has_group('polo_core.group_polo_manager')
            or self.env.user.has_group('polo_core.group_polo_admin')
        ):
            raise AccessError(
                'User must belong to Polo KAM (polo_core.group_polo_kam) or higher to approve session drafts.'
            )

    def _parse_json_safe(self, raw, expected_type):
        if not raw:
            return expected_type()
        try:
            parsed = json.loads(raw) if isinstance(raw, str) else raw
        except (ValueError, TypeError) as exc:
            raise ValidationError(f'Malformed JSON in KAM session draft: {exc}') from exc
        if not isinstance(parsed, expected_type):
            raise ValidationError(
                f'Expected {expected_type.__name__} in KAM draft payload, got {type(parsed).__name__}.'
            )
        return parsed

    def approve_draft(self):
        """Strictly human-only atomic commit of initiatives, tasks, and notes inside one DB transaction."""
        self.ensure_one()
        self._assert_human_kam_reviewer()

        with self.env.cr.savepoint():
            # Lock row and check pending guard to prevent double-commit races
            self.env.cr.execute(
                'SELECT status FROM polo_kam_session_draft WHERE id = %s FOR UPDATE',
                (self.id,),
            )
            row = self.env.cr.fetchone()
            current_status = row[0] if row else self.status
            if current_status != 'pending':
                raise UserError(
                    f"Cannot approve KAM draft in status '{current_status}'; only pending drafts may be approved."
                )

            note_draft = self._parse_json_safe(self.note_draft_json, dict)
            initiative_drafts = self._parse_json_safe(self.initiative_drafts_json, list)
            task_drafts = self._parse_json_safe(self.task_drafts_json, list)

            now = fields.Datetime.now()
            created_initiatives = self.env['polo.kam.initiative']
            created_tasks = self.env['project.task']

            # 1. Commit AI summary note onto parent session
            self.session_id.write({
                'ai_note_json': json.dumps(note_draft, sort_keys=True),
                'ai_note_status': 'approved',
                'committed_at': now,
            })

            # Post Chatter summary note on Key Account partner when summary text present
            summary_text = note_draft.get('summary') or note_draft.get('body') or note_draft.get('title')
            if summary_text and self.partner_id:
                sender_email = (
                    self.env.user.email_formatted
                    or self.company_id.email
                    or 'noreply@polo.local'
                )
                self.partner_id.sudo().message_post(
                    body=str(summary_text),
                    subject=note_draft.get('title') or f'KAM Session Note: {self.session_id.title}',
                    message_type='comment',
                    subtype_xmlid='mail.mt_note',
                    author_id=self.env.user.partner_id.id,
                    email_from=sender_email,
                )

            # 2. Materialize initiatives in initial stage ('initiative')
            init_by_temp_key = {}
            Initiative = self.env['polo.kam.initiative'].with_company(self.company_id)
            for idx, item in enumerate(initiative_drafts):
                if not isinstance(item, dict) or not item.get('title'):
                    raise ValidationError(f'Initiative draft #{idx + 1} is missing a required title.')
                init_vals = {
                    'company_id': self.company_id.id,
                    'partner_id': self.partner_id.id,
                    'session_id': self.session_id.id,
                    'title': str(item['title']).strip(),
                    'description': item.get('description') or False,
                    'stage': 'initiative',
                    'priority': item.get('priority') if item.get('priority') in ('low', 'medium', 'high', 'critical') else 'medium',
                    'estimated_value_micros': int(item.get('estimated_value_micros') or 0),
                    'owner_id': item.get('owner_id') or self.env.user.id,
                    'created_by_id': self.env.user.id,
                }
                rec = Initiative.create(init_vals)
                created_initiatives |= rec
                if item.get('temp_key'):
                    init_by_temp_key[item['temp_key']] = rec

            # 3. Materialize project tasks linked to account & optional initiative
            Task = self.env['project.task'].with_company(self.company_id)
            for idx, t_item in enumerate(task_drafts):
                if not isinstance(t_item, dict) or not t_item.get('title'):
                    raise ValidationError(f'Task draft #{idx + 1} is missing a required title.')
                linked_init = init_by_temp_key.get(t_item.get('initiative_temp_key'))
                if not linked_init and len(created_initiatives) == 1:
                    linked_init = created_initiatives[0]
                task_vals = {
                    'company_id': self.company_id.id,
                    'name': str(t_item['title']).strip(),
                    'description': t_item.get('description') or False,
                    'partner_id': self.partner_id.id,
                    'kam_initiative_id': linked_init.id if linked_init else False,
                    'task_kind': 'kam',
                    'polo_task_status': 'open',
                    'date_deadline': t_item.get('due_date') or False,
                    'user_ids': [(4, t_item.get('assignee_id') or self.env.user.id)],
                }
                created_tasks |= Task.create(task_vals)

            # 4. Mark draft approved
            self.write({
                'status': 'approved',
                'reviewed_by_id': self.env.user.id,
                'reviewed_at': now,
            })

            # 5. Immutable audit entry
            self.env['polo.audit.log'].record(
                company_id=self.company_id.id,
                actor_user_id=self.env.user.id,
                action='kam_draft.approved',
                model_name='polo.kam.session.draft',
                res_id=self.id,
                legacy_uuid=self.legacy_uuid,
                payload={
                    'session_id': self.session_id.id,
                    'created_initiative_ids': created_initiatives.ids,
                    'created_task_ids': created_tasks.ids,
                },
            )

        return {
            'draft_id': self.id,
            'initiatives': created_initiatives,
            'tasks': created_tasks,
            'session': self.session_id,
        }

    def reject_draft(self, reason=None):
        self.ensure_one()
        self._assert_human_kam_reviewer()
        self.env.cr.execute(
            'SELECT status FROM polo_kam_session_draft WHERE id = %s FOR UPDATE',
            (self.id,),
        )
        row = self.env.cr.fetchone()
        if not row or row[0] != 'pending':
            raise UserError('Only pending KAM drafts can be rejected.')
        now = fields.Datetime.now()
        self.write({
            'status': 'rejected',
            'reviewed_by_id': self.env.user.id,
            'reviewed_at': now,
        })
        self.session_id.write({'ai_note_status': 'rejected'})
        self.env['polo.audit.log'].record(
            company_id=self.company_id.id,
            actor_user_id=self.env.user.id,
            action='kam_draft.rejected',
            model_name='polo.kam.session.draft',
            res_id=self.id,
            legacy_uuid=self.legacy_uuid,
            payload={'reason': reason},
        )
        return True
