# -*- coding: utf-8 -*-
{
    'name': 'Polo PreSales RFP Automation & BidFact Ledger',
    'version': '18.0.1.0.0',
    'category': 'Sales/CRM',
    'summary': 'RFP workspace, fail-closed NDA Tier-D guard, 10-stage orchestration & stuck-run reaper, immutable ADR-0004 BidFact ledger, Gate 1 & Gate 2 approvals, proposals, and unified pgvector reference library.',
    'author': 'Polo PreSales Engineering',
    'website': 'https://github.com/mysticalsin/polo',
    'license': 'LGPL-3',
    'depends': [
        'polo_bid',
    ],
    'data': [
        'security/polo_rfp_security.xml',
        'security/ir.model.access.csv',
        'data/polo_rfp_cron.xml',
        'views/polo_rfp_views.xml',
    ],
    'installable': True,
    'application': False,
    'auto_install': False,
}
