# -*- coding: utf-8 -*-
{
    'name': 'Polo 360° Global & Key Account Management (GAM & KAM)',
    'version': '18.0.1.0.0',
    'category': 'Sales/CRM',
    'summary': 'Global Account Management (GAM) multi-country hierarchy rollups, Key Account Management (KAM) tiers & consultants, transcript sessions, human-gated session draft approval, 4-stage initiative transitions with atomic CRM opportunity & ABC/OM handoff minting, and prospection reconciliation.',
    'author': 'Polo PreSales Engineering',
    'website': 'https://github.com/mysticalsin/polo',
    'license': 'LGPL-3',
    'depends': [
        'polo_bid',
    ],
    'data': [
        'security/polo_kam_security.xml',
        'security/ir.model.access.csv',
        'data/polo_kam_cron.xml',
        'views/polo_kam_views.xml',
    ],
    'installable': True,
    'application': False,
    'auto_install': False,
}
