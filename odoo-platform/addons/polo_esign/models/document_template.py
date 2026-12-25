import hashlib
import json
import re

from markupsafe import escape

from odoo import api, fields, models
from odoo.exceptions import AccessError, ValidationError

VAR_PLACEHOLDER_RE = re.compile(r'\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}')


def _normalize_variables_json(val):
    if val is None or val is False:
        return '{}'
    if isinstance(val, dict):
        return json.dumps(val, sort_keys=True)
    if isinstance(val, str):
        stripped = val.strip()
        if not stripped:
            return '{}'
        try:
            parsed = json.loads(stripped)
        except ValueError as exc:
            raise ValidationError(f'variables_json must be valid JSON: {exc}') from exc
        if not isinstance(parsed, dict):
            raise ValidationError('variables_json must be a JSON object.')
        return json.dumps(parsed, sort_keys=True)
    raise ValidationError('variables_json must be a JSON string or dict.')


class PoloDocumentTemplate(models.Model):
    _name = 'polo.document.template'
    _description = 'E-Sign Document Template'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'name asc'

    name = fields.Char(string='Template Name', required=True, index=True)
    category = fields.Selection(
        [
            ('quote', 'Quote'),
            ('msa', 'MSA'),
            ('sow', 'SOW'),
            ('nda', 'NDA'),
            ('proposal', 'Proposal'),
            ('custom', 'Custom'),
        ],
        string='Category',
        required=True,
        default='msa',
        index=True,
    )
    description = fields.Text(string='Description')
    body_html = fields.Html(string='Template HTML Body', required=True, sanitize=True)
    variables_json = fields.Text(string='Default Variables JSON', required=True, default='{}')
    active_version_id = fields.Many2one(
        'polo.document.template.version',
        string='Active Published Version',
        readonly=True,
        ondelete='set null',
    )
    version_ids = fields.One2many(
        'polo.document.template.version',
        'template_id',
        string='Immutable Versions',
    )
    version_count = fields.Integer(
        string='Version Count',
        compute='_compute_version_count',
    )

    _sql_constraints = [
        (
            'polo_document_template_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    @api.depends('version_ids')
    def _compute_version_count(self):
        counts = {}
        real_ids = [r.id for r in self if r.id and not isinstance(r.id, models.NewId)]
        if real_ids:
            for tmpl, cnt in self.env['polo.document.template.version']._read_group(
                [('template_id', 'in', real_ids)],
                groupby=['template_id'],
                aggregates=['__count'],
            ):
                if tmpl:
                    counts[tmpl.id] = int(cnt or 0)
        for rec in self:
            rec.version_count = counts.get(rec.id, 0)

    @api.model_create_multi
    def create(self, vals_list):
        for vals in vals_list:
            if 'variables_json' in vals:
                vals['variables_json'] = _normalize_variables_json(vals['variables_json'])
        return super().create(vals_list)

    def write(self, vals):
        if 'variables_json' in vals:
            vals['variables_json'] = _normalize_variables_json(vals['variables_json'])
        return super().write(vals)

    def action_publish_version(self):
        """Create an immutable version snapshot and mark it as active_version_id."""
        self.ensure_one()
        latest = self.env['polo.document.template.version'].sudo().search(
            [('template_id', '=', self.id)],
            order='version_number desc',
            limit=1,
        )
        next_version = (latest.version_number if latest else 0) + 1
        body_text = str(self.body_html or '')
        checksum = hashlib.sha256(body_text.encode('utf-8')).hexdigest()
        version = self.env['polo.document.template.version'].sudo().create({
            'company_id': self.company_id.id,
            'template_id': self.id,
            'version_number': next_version,
            'body_html': self.body_html,
            'variables_json': self.variables_json or '{}',
            'created_by_id': self.env.user.id,
            'checksum_sha256': checksum,
        })
        self.write({'active_version_id': version.id})
        self.env['polo.audit.log'].sudo().record(
            self.company_id.id,
            self.env.user.id,
            'esign.template.version_published',
            self._name,
            self.id,
            legacy_uuid=self.legacy_uuid,
            payload={'version_number': next_version, 'checksum_sha256': checksum},
        )
        return version

    def render_body(self, variables=None):
        """Safely substitute {{variable}} placeholders with HTML-escaped values."""
        self.ensure_one()
        defaults = json.loads(self.variables_json or '{}')
        merged = {**defaults, **(variables or {})}
        source_html = str(
            self.active_version_id.body_html if self.active_version_id else self.body_html or ''
        )

        def _replace(match):
            key = match.group(1)
            if key in merged and merged[key] is not None:
                return str(escape(str(merged[key])))
            return match.group(0)

        return VAR_PLACEHOLDER_RE.sub(_replace, source_html)


class PoloDocumentTemplateVersion(models.Model):
    _name = 'polo.document.template.version'
    _description = 'Immutable Document Template Version Snapshot'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'template_id asc, version_number desc'

    template_id = fields.Many2one(
        'polo.document.template',
        string='Template',
        required=True,
        ondelete='restrict',
        index=True,
    )
    version_number = fields.Integer(string='Version #', required=True, readonly=True)
    body_html = fields.Html(string='Snapshot HTML Body', required=True, readonly=True)
    variables_json = fields.Text(string='Variables Snapshot JSON', readonly=True, default='{}')
    created_by_id = fields.Many2one(
        'res.users',
        string='Published By',
        default=lambda self: self.env.user,
        readonly=True,
        ondelete='restrict',
    )
    checksum_sha256 = fields.Char(string='SHA-256 Checksum', size=64, readonly=True)

    _sql_constraints = [
        (
            'polo_doc_template_version_uniq',
            'unique(template_id, version_number)',
            'Template version number must be unique per template.',
        ),
        (
            'polo_doc_template_version_legacy_uuid_uniq',
            'unique(company_id, legacy_uuid)',
            'Legacy UUID must be unique per company.',
        ),
    ]

    def init(self):
        super().init()
        self.env.cr.execute(
            """
            CREATE OR REPLACE FUNCTION polo_doc_tmpl_ver_immutable_fn()
            RETURNS TRIGGER AS $$
            BEGIN
                RAISE EXCEPTION
                    'polo_document_template_version is strictly append-only; % is prohibited', TG_OP
                    USING ERRCODE = '42501';
            END;
            $$ LANGUAGE plpgsql;

            DROP TRIGGER IF EXISTS polo_doc_tmpl_ver_immutable_trg ON polo_document_template_version;
            CREATE TRIGGER polo_doc_tmpl_ver_immutable_trg
                BEFORE UPDATE OR DELETE OR TRUNCATE ON polo_document_template_version
                FOR EACH STATEMENT
                EXECUTE FUNCTION polo_doc_tmpl_ver_immutable_fn();
            ALTER TABLE polo_document_template_version ENABLE ALWAYS TRIGGER polo_doc_tmpl_ver_immutable_trg;
            """
        )

    def write(self, vals):
        raise AccessError(
            'Document template versions are immutable snapshots and cannot be modified.'
        )

    def unlink(self):
        raise AccessError(
            'Document template versions are immutable snapshots and cannot be deleted.'
        )
