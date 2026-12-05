# -*- coding: utf-8 -*-
{
    'name': 'Polo PreSales Bid Piloting & Pipeline',
    'version': '18.0.1.0.0',
    'category': 'Sales/CRM',
    'summary': '7-stage canonical pipeline, 64-bit integer micros, atomic lead conversion, 10-criteria Bid/No-Bid matrix, MemOS L1/L2/L3, decision unit, competitors, win/loss analytics, forecasts, and predictive ML scores.',
    'author': 'Polo PreSales Engineering',
    'website': 'https://github.com/mysticalsin/polo',
    'license': 'LGPL-3',
    'depends': [
        'polo_core',
        'crm',
        'project',
        'sale_management',
        'account',
    ],
    'data': [
        'security/polo_bid_security.xml',
        'security/ir.model.access.csv',
        'data/crm_stage_data.xml',
        'data/polo_bid_cron.xml',
        'views/polo_bid_views.xml',
    ],
    'installable': True,
    'application': False,
    'auto_install': False,
}
