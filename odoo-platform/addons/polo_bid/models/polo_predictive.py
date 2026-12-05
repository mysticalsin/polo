# -*- coding: utf-8 -*-
from odoo import fields, models


class PoloPredictiveModel(models.Model):
    _name = 'polo.predictive.model'
    _description = 'Polo Trained Predictive ML Model Artifact'
    _inherit = ['polo.legacy.uuid.mixin']
    _order = 'entity_type, version desc, id desc'

    entity_type = fields.Selection(
        selection=[
            ('opportunity', 'Opportunity Win Probability'),
            ('lead', 'Lead Conversion Propensity'),
        ],
        string='Entity Type',
        required=True,
        default='opportunity',
        index=True,
    )
    version = fields.Integer(string='Model Version', required=True, default=1)
    algorithm = fields.Selection(
        selection=[
            ('xgboost', 'XGBoost'),
            ('logistic_regression', 'Logistic Regression'),
        ],
        string='Algorithm',
        default='xgboost',
        required=True,
    )
    accuracy_metrics_json = fields.Text(string='Accuracy Metrics (JSON)', default='{}')
    trained_at = fields.Datetime(string='Trained At', default=fields.Datetime.now)
    sample_count = fields.Integer(string='Training Sample Count', default=0)
    artifact_s3_key = fields.Char(string='S3 Model Artifact Key')
    is_active = fields.Boolean(string='Active Production Model', default=True, index=True)

    _sql_constraints = [
        (
            'polo_predictive_model_ver_uniq',
            'UNIQUE (company_id, entity_type, version)',
            'Predictive model version must be unique per company and entity type.',
        ),
    ]


class PoloPredictiveScore(models.Model):
    _name = 'polo.predictive.score'
    _description = 'Polo Predictive ML Win/Propensity Score'
    _inherit = ['polo.legacy.uuid.mixin', 'polo.soft.delete.mixin']
    _order = 'create_date desc, id desc'

    target_model = fields.Char(string='Target Model', required=True, default='crm.lead', index=True)
    target_res_id = fields.Integer(string='Target Record ID', required=True, index=True)
    target_legacy_uuid = fields.Char(string='Target Legacy UUID', size=36, index=True)
    lead_id = fields.Many2one('crm.lead', string='Lead / Opportunity', ondelete='cascade', index=True)
    kind = fields.Selection(
        selection=[
            ('win_probability', 'Win Probability'),
            ('lead_propensity', 'Lead Conversion Propensity'),
        ],
        string='Score Kind',
        required=True,
        default='win_probability',
        index=True,
    )
    score = fields.Integer(string='Score (0-100)', required=True, default=0)
    confidence_bps = fields.Integer(string='Confidence (bps 0-10000)', default=0)
    features_json = fields.Text(string='SHAP / Feature Drivers (JSON)', default='{}')
    model_version = fields.Char(string='Model Version')
    recommended_action = fields.Text(string='Recommended Action')
    expires_at = fields.Datetime(string='Expires At', index=True)
