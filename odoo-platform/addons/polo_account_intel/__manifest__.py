{
    'name': 'Polo Account Intelligence 360',
    'version': '18.0.1.0.0',
    'category': 'Sales/CRM',
    'summary': 'Account 360 enrichment, human field overrides, tech stack, buying signals, contracts, governance, cross-sell, sector metrics, sales toolkits, and human-gated AI insights',
    'author': 'Polo PreSales',
    'website': 'https://polo.presales.local',
    'license': 'LGPL-3',
    'depends': [
        'polo_core',
        'polo_bid',
        'polo_kam',
    ],
    'data': [
        'security/ir.model.access.csv',
        'security/security_rules.xml',
        'views/account_intel_views.xml',
        'views/menus.xml',
    ],
    'installable': True,
    'application': False,
    'auto_install': False,
}
