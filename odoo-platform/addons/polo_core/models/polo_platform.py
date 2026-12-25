# -*- coding: utf-8 -*-
from odoo import api, fields, models


class PoloPlugin(models.Model):
    _name = 'polo.plugin'
    _description = 'Polo Installed Extension Plugin'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'name, id'

    manifest_url = fields.Char(string='Manifest URL', required=True)
    name = fields.Char(string='Plugin Name', required=True)
    version = fields.Char(string='Version', required=True, default='1.0.0')
    permissions_json = fields.Text(string='Permissions (JSON)', default='[]')
    config_json = fields.Text(string='Config (JSON)', default='{}')
    installed_at = fields.Datetime(string='Installed At', default=fields.Datetime.now)

    _sql_constraints = [
        (
            'polo_plugin_manifest_company_uniq',
            'UNIQUE (company_id, manifest_url)',
            'Plugin manifest URL must be unique per company.',
        ),
    ]


class PoloNotification(models.Model):
    _name = 'polo.notification'
    _description = 'Polo In-App & Push Notification'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'create_date desc, id desc'

    user_id = fields.Many2one(
        'res.users',
        string='Recipient',
        required=True,
        index=True,
        ondelete='cascade',
    )
    notif_type = fields.Char(string='Notification Type', required=True, index=True)
    title = fields.Char(string='Title', required=True)
    body = fields.Text(string='Body')
    res_model = fields.Char(string='Target Model', index=True)
    res_id = fields.Integer(string='Target Record ID', index=True)
    target_url = fields.Char(string='Target URL')
    read_at = fields.Datetime(string='Read At', index=True)

    def action_mark_read(self):
        return self.write({'read_at': fields.Datetime.now()})


class PoloNotificationPref(models.Model):
    _name = 'polo.notification.pref'
    _description = 'Polo Per-User Notification Preferences'
    _inherit = ['polo.legacy.uuid.mixin']

    user_id = fields.Many2one(
        'res.users',
        string='User',
        required=True,
        index=True,
        ondelete='cascade',
    )
    email_digest = fields.Boolean(string='Daily Email Digest', default=True)
    mention_push = fields.Boolean(string='@Mention Alerts', default=True)
    task_due_soon = fields.Boolean(string='Task Due Soon Alerts', default=True)
    deal_stage_change = fields.Boolean(string='Deal Stage Change Alerts', default=True)

    _sql_constraints = [
        (
            'polo_notif_pref_user_company_uniq',
            'UNIQUE (company_id, user_id)',
            'Notification preferences must be unique per user and company.',
        ),
    ]


class PoloComment(models.Model):
    _name = 'polo.comment'
    _description = 'Polo Threaded Record Comment'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'create_date asc, id asc'

    res_model = fields.Char(string='Target Model', required=True, index=True)
    res_id = fields.Integer(string='Target Record ID', required=True, index=True)
    author_id = fields.Many2one(
        'res.users',
        string='Author',
        required=True,
        default=lambda self: self.env.user,
    )
    body_md = fields.Text(string='Comment (Markdown)', required=True)
    parent_id = fields.Many2one(
        'polo.comment',
        string='Parent Comment',
        ondelete='cascade',
        index=True,
    )
    resolved_at = fields.Datetime(string='Resolved At')
    mail_message_id = fields.Many2one('mail.message', string='Chatter Message', ondelete='set null')
    mention_ids = fields.One2many('polo.mention', 'comment_id', string='Mentions')


class PoloMention(models.Model):
    _name = 'polo.mention'
    _description = 'Polo @Mention Record'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'create_date desc, id desc'

    comment_id = fields.Many2one(
        'polo.comment',
        string='Comment',
        required=True,
        ondelete='cascade',
        index=True,
    )
    user_id = fields.Many2one(
        'res.users',
        string='Mentioned User',
        required=True,
        index=True,
        ondelete='cascade',
    )
    read_at = fields.Datetime(string='Read At')


class PoloProviderHealth(models.Model):
    _name = 'polo.provider.health'
    _description = 'Polo External Provider Health Telemetry'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']

    provider = fields.Char(string='Provider Key', required=True, index=True)
    status = fields.Selection(
        selection=[
            ('healthy', 'Healthy'),
            ('degraded', 'Degraded'),
            ('down', 'Down'),
            ('unknown', 'Unknown'),
        ],
        string='Status',
        default='unknown',
        required=True,
    )
    latency_ms = fields.Integer(string='Latency (ms)')
    last_checked_at = fields.Datetime(string='Last Checked At', default=fields.Datetime.now)
    message = fields.Text(string='Message')
    metadata_json = fields.Text(string='Metadata (JSON)', default='{}')

    _sql_constraints = [
        (
            'polo_provider_health_uniq',
            'UNIQUE (company_id, provider)',
            'Provider health row must be unique per company and provider.',
        ),
    ]


class PoloQueueHealth(models.Model):
    _name = 'polo.queue.health'
    _description = 'Polo Async Worker Queue Health'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']

    queue_name = fields.Char(string='Queue Name', required=True, index=True)
    waiting = fields.Integer(string='Waiting', default=0)
    active_jobs = fields.Integer(string='Active Jobs', default=0)
    failed = fields.Integer(string='Failed', default=0)
    completed = fields.Integer(string='Completed', default=0)
    last_checked_at = fields.Datetime(string='Last Checked At', default=fields.Datetime.now)

    _sql_constraints = [
        (
            'polo_queue_health_uniq',
            'UNIQUE (company_id, queue_name)',
            'Queue health row must be unique per company and queue name.',
        ),
    ]


class PoloReleaseScore(models.Model):
    _name = 'polo.release.score'
    _description = 'Polo 100-Point Release Quality Rubric Score'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'scored_at desc, id desc'

    functional_score = fields.Integer(string='Functional (/25)', default=0)
    code_score = fields.Integer(string='Code (/25)', default=0)
    design_score = fields.Integer(string='Design (/25)', default=0)
    infra_score = fields.Integer(string='Infra (/25)', default=0)
    total_score = fields.Integer(
        string='Total (/100)',
        compute='_compute_total_score',
        store=True,
    )
    notes_json = fields.Text(string='Rubric Notes (JSON)', default='{}')
    scored_at = fields.Datetime(string='Scored At', default=fields.Datetime.now)

    @api.depends('functional_score', 'code_score', 'design_score', 'infra_score')
    def _compute_total_score(self):
        for rec in self:
            rec.total_score = (
                (rec.functional_score or 0)
                + (rec.code_score or 0)
                + (rec.design_score or 0)
                + (rec.infra_score or 0)
            )


class PoloTag(models.Model):
    _name = 'polo.tag'
    _description = 'Polo Unified Tag'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'name, id'

    name = fields.Char(string='Tag Name', required=True, index=True)
    color_hex = fields.Char(string='Color Hex', default='#006b4f')
    partner_category_id = fields.Many2one(
        'res.partner.category',
        string='Partner Category',
        ondelete='set null',
    )
    created_by_id = fields.Many2one(
        'res.users',
        string='Created By',
        default=lambda self: self.env.user,
    )

    _sql_constraints = [
        (
            'polo_tag_name_company_uniq',
            'UNIQUE (company_id, name)',
            'Tag name must be unique per company.',
        ),
    ]


class PoloEntityTag(models.Model):
    _name = 'polo.entity.tag'
    _description = 'Polo Entity Tag Assignment'
    _inherit = ['polo.legacy.uuid.mixin']

    tag_id = fields.Many2one(
        'polo.tag',
        string='Tag',
        required=True,
        ondelete='cascade',
        index=True,
    )
    entity_type = fields.Char(string='Entity Type', required=True, index=True)
    entity_res_id = fields.Integer(string='Entity Record ID', required=True, index=True)
    entity_legacy_uuid = fields.Char(string='Entity Legacy UUID', size=36, index=True)
    tagged_by_id = fields.Many2one(
        'res.users',
        string='Tagged By',
        default=lambda self: self.env.user,
    )
    tagged_at = fields.Datetime(string='Tagged At', default=fields.Datetime.now)

    _sql_constraints = [
        (
            'polo_entity_tag_uniq',
            'UNIQUE (company_id, tag_id, entity_type, entity_res_id)',
            'Tag is already applied to this entity.',
        ),
    ]


class PoloYjsDocument(models.Model):
    _name = 'polo.yjs.document'
    _table = 'polo_yjs_documents'
    _description = 'Polo Durable Yjs CRDT Document Snapshot'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'updated_at desc, id desc'

    doc_id = fields.Char(
        string='Document ID',
        required=True,
        index=True,
    )
    state_b64 = fields.Text(
        string='Compacted Yjs State (Base64)',
    )
    state_vector_b64 = fields.Text(
        string='Yjs State Vector (Base64)',
    )
    updated_by_id = fields.Many2one(
        'res.users',
        string='Updated By',
        ondelete='set null',
        index=True,
    )
    updated_at = fields.Datetime(
        string='Updated At (UTC)',
        default=fields.Datetime.now,
        index=True,
    )

    _sql_constraints = [
        (
            'polo_yjs_doc_company_doc_uniq',
            'UNIQUE (company_id, doc_id)',
            'Yjs document ID must be unique per company.',
        ),
    ]

    def serialize_snapshot(self):
        self.ensure_one()
        return {
            'id': self.id,
            'legacy_uuid': self.legacy_uuid,
            'company_id': self.company_id.id,
            'doc_id': self.doc_id,
            'state_b64': self.state_b64 or '',
            'state_vector_b64': self.state_vector_b64 or '',
            'updated_by_id': self.updated_by_id.id if self.updated_by_id else None,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None,
        }

    @api.model
    def _assert_tenant_access(self, cid, require_write=False):
        from odoo.exceptions import AccessError
        if self.env.su:
            return
        allowed = set(self.env.user.company_ids.ids)
        if self.env.user.company_id:
            allowed.add(self.env.user.company_id.id)
        if cid not in allowed:
            raise AccessError('Cross-tenant Yjs snapshot access is strictly prohibited.')
        if require_write:
            self.check_access('write')

    @api.model
    def get_snapshot(self, company_id, doc_id):
        from odoo.exceptions import ValidationError
        from .mixins import set_rls_company

        cid = company_id.id if hasattr(company_id, 'id') else int(company_id or 0)
        clean_doc = (doc_id or '').strip()
        if cid <= 0 or not clean_doc:
            raise ValidationError('company_id and doc_id are required.')
        self._assert_tenant_access(cid, require_write=False)
        set_rls_company(self.env, cid)
        return self.sudo().search([
            ('company_id', '=', cid),
            ('doc_id', '=', clean_doc),
        ], limit=1)

    @api.model
    def upsert_snapshot(self, company_id, doc_id, state_b64, updated_by_id=None, state_vector_b64=None):
        from odoo.exceptions import ValidationError
        from .mixins import set_rls_company

        cid = company_id.id if hasattr(company_id, 'id') else int(company_id or 0)
        clean_doc = (doc_id or '').strip()
        if cid <= 0:
            raise ValidationError('Valid company_id is required.')
        if not clean_doc:
            raise ValidationError('doc_id is required.')
        if state_b64 is None:
            raise ValidationError('state_b64 is required.')

        self._assert_tenant_access(cid, require_write=True)
        set_rls_company(self.env, cid)
        uid = False
        if updated_by_id and self.env.su:
            uid = updated_by_id.id if hasattr(updated_by_id, 'id') else int(updated_by_id)
        elif self.env.uid:
            uid = self.env.uid

        now = fields.Datetime.now()
        self.env.cr.execute(
            'SELECT id FROM polo_yjs_documents WHERE company_id = %s AND doc_id = %s FOR UPDATE',
            (cid, clean_doc),
        )
        row = self.env.cr.fetchone()
        vals = {
            'state_b64': str(state_b64),
            'updated_by_id': uid or False,
            'updated_at': now,
        }
        if state_vector_b64 is not None:
            vals['state_vector_b64'] = str(state_vector_b64)

        if row:
            rec = self.sudo().browse(row[0])
            rec.write(vals)
            return rec

        vals.update({
            'company_id': cid,
            'doc_id': clean_doc,
        })
        return self.sudo().create(vals)

