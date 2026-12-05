{
    'name': 'Polo Omnichannel Communications & Workflows',
    'version': '18.0.1.0.0',
    'category': 'Sales/CRM',
    'summary': 'Two-way Calendar sync, encrypted OAuth tokens with separate mail/calendar deltas, Email tracking, Public Bookings, Calls, SMS with TCPA consent, Slack, Webhooks, and Workflows',
    'author': 'Polo PreSales',
    'website': 'https://polo.presales.local',
    'license': 'LGPL-3',
    'depends': [
        'polo_core',
        'crm',
        'calendar',
        'base_automation',
    ],
    'data': [
        'security/ir.model.access.csv',
        'security/security_rules.xml',
        'views/comms_views.xml',
        'views/menus.xml',
    ],
    'installable': True,
    'application': False,
    'auto_install': False,
}
