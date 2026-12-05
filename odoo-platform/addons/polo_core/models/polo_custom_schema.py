# -*- coding: utf-8 -*-
import json

from odoo import api, fields, models
from odoo.exceptions import ValidationError


class PoloCustomObject(models.Model):
    _name = 'polo.custom.object'
    _description = 'Polo Custom Object Definition'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'label_singular, id'

    object_key = fields.Char(string='Object Key', required=True, index=True)
    label_singular = fields.Char(string='Singular Label', required=True)
    label_plural = fields.Char(string='Plural Label', required=True)
    description = fields.Text(string='Description')
    icon = fields.Char(string='Icon', default='box')
    color = fields.Char(string='Color', default='#006b4f')
    field_ids = fields.One2many(
        'polo.custom.field',
        'custom_object_id',
        string='Fields',
    )
    relation_ids = fields.One2many(
        'polo.custom.object.relation',
        'custom_object_id',
        string='Relations',
    )
    record_ids = fields.One2many(
        'polo.custom.object.record',
        'custom_object_id',
        string='Records',
    )

    _sql_constraints = [
        (
            'polo_custom_object_key_company_uniq',
            'UNIQUE (company_id, object_key)',
            'Custom object key must be unique per company.',
        ),
    ]


class PoloCustomField(models.Model):
    _name = 'polo.custom.field'
    _description = 'Polo Custom Field Definition'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'entity_type, sequence, id'

    entity_type = fields.Selection(
        selection=[
            ('company', 'Company / Account'),
            ('contact', 'Contact'),
            ('lead', 'Lead'),
            ('opportunity', 'Opportunity'),
            ('task', 'Task'),
            ('custom_object', 'Custom Object'),
        ],
        string='Entity Type',
        required=True,
        default='opportunity',
        index=True,
    )
    field_key = fields.Char(string='Field Key', required=True, index=True)
    label = fields.Char(string='Label', required=True)
    field_type = fields.Selection(
        selection=[
            ('text', 'Text'),
            ('number', 'Number'),
            ('boolean', 'Boolean'),
            ('date', 'Date'),
            ('datetime', 'Date & Time'),
            ('select', 'Single Select'),
            ('multiselect', 'Multi Select'),
            ('url', 'URL'),
            ('email', 'Email'),
            ('currency', 'Currency'),
            ('json', 'JSON'),
        ],
        string='Field Type',
        required=True,
        default='text',
    )
    options_json = fields.Text(string='Options (JSON)')
    default_value_json = fields.Text(string='Default Value (JSON)')
    is_required = fields.Boolean(string='Required', default=False)
    sequence = fields.Integer(string='Sequence', default=10)
    custom_object_id = fields.Many2one(
        'polo.custom.object',
        string='Custom Object',
        ondelete='cascade',
        index=True,
    )

    _sql_constraints = [
        (
            'polo_custom_field_key_uniq',
            'UNIQUE (company_id, entity_type, field_key)',
            'Custom field key must be unique per company and entity type.',
        ),
    ]

    @api.constrains('options_json', 'default_value_json')
    def _check_valid_json(self):
        for rec in self:
            for attr in ('options_json', 'default_value_json'):
                raw = rec[attr]
                if raw:
                    try:
                        json.loads(raw)
                    except ValueError as exc:
                        raise ValidationError(f'Invalid JSON in {attr}: {exc}') from exc


class PoloCustomFieldValue(models.Model):
    _name = 'polo.custom.field.value'
    _description = 'Polo Custom Field Value'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'id desc'

    definition_id = fields.Many2one(
        'polo.custom.field',
        string='Field Definition',
        required=True,
        ondelete='cascade',
        index=True,
    )
    entity_type = fields.Char(string='Entity Type', required=True, index=True)
    entity_res_id = fields.Integer(string='Entity Record ID', required=True, index=True)
    entity_legacy_uuid = fields.Char(string='Entity Legacy UUID', size=36, index=True)
    value_json = fields.Text(string='Value (JSON)', required=True, default='null')

    _sql_constraints = [
        (
            'polo_custom_field_value_uniq',
            'UNIQUE (company_id, entity_type, entity_res_id, definition_id)',
            'Only one value per custom field definition and record is allowed.',
        ),
    ]

    @api.constrains('value_json')
    def _check_value_json(self):
        for rec in self:
            if rec.value_json:
                try:
                    json.loads(rec.value_json)
                except ValueError as exc:
                    raise ValidationError(f'Invalid JSON value: {exc}') from exc


class PoloCustomObjectRelation(models.Model):
    _name = 'polo.custom.object.relation'
    _description = 'Polo Custom Object Relation Definition'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']

    custom_object_id = fields.Many2one(
        'polo.custom.object',
        string='Custom Object',
        required=True,
        ondelete='cascade',
        index=True,
    )
    relation_key = fields.Char(string='Relation Key', required=True, index=True)
    label = fields.Char(string='Label', required=True)
    related_entity_type = fields.Char(string='Related Entity Type', required=True)
    cardinality = fields.Selection(
        selection=[
            ('one_to_one', 'One-to-One'),
            ('one_to_many', 'One-to-Many'),
            ('many_to_many', 'Many-to-Many'),
        ],
        string='Cardinality',
        default='one_to_many',
        required=True,
    )
    is_required = fields.Boolean(string='Required', default=False)
    junction_schema_json = fields.Text(string='Junction Schema (JSON)')

    _sql_constraints = [
        (
            'polo_custom_object_rel_key_uniq',
            'UNIQUE (company_id, custom_object_id, relation_key)',
            'Relation key must be unique per custom object.',
        ),
    ]


class PoloCustomObjectRecord(models.Model):
    _name = 'polo.custom.object.record'
    _description = 'Polo Custom Object Record'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'id desc'

    custom_object_id = fields.Many2one(
        'polo.custom.object',
        string='Custom Object',
        required=True,
        ondelete='cascade',
        index=True,
    )
    record_key = fields.Char(string='Record Key', required=True, index=True)
    values_json = fields.Text(string='Record Values (JSON)', required=True, default='{}')
    created_by_id = fields.Many2one(
        'res.users',
        string='Created By',
        default=lambda self: self.env.user,
    )

    _sql_constraints = [
        (
            'polo_custom_obj_record_key_uniq',
            'UNIQUE (company_id, custom_object_id, record_key)',
            'Record key must be unique per custom object.',
        ),
    ]

    @api.constrains('values_json', 'custom_object_id')
    def _check_values_against_schema(self):
        for rec in self:
            try:
                payload = json.loads(rec.values_json or '{}')
            except ValueError as exc:
                raise ValidationError(f'Invalid JSON in values_json: {exc}') from exc
            if not isinstance(payload, dict):
                raise ValidationError('values_json must be a JSON object.')
            required_fields = rec.custom_object_id.field_ids.filtered(
                lambda f: f.active and f.is_required
            )
            for field_def in required_fields:
                if field_def.field_key not in payload or payload[field_def.field_key] in (None, ''):
                    raise ValidationError(
                        f"Missing required custom field '{field_def.field_key}' for custom object "
                        f"'{rec.custom_object_id.object_key}'."
                    )
