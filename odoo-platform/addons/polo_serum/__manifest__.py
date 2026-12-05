{
    'name': 'Polo SERUM AI Governance & Crews',
    'version': '18.0.1.0.0',
    'category': 'Technical/AI Governance',
    'summary': 'SERUM versioned runtime policy control plane, ADR-0003 guardrails, secret-leak prevention, EU AI Act Art. 50 invocation ledger with 90-day purge, and multi-agent Crews',
    'author': 'Polo PreSales',
    'website': 'https://polo.presales.local',
    'license': 'LGPL-3',
    'depends': [
        'polo_core',
    ],
    'data': [
        'security/ir.model.access.csv',
        'security/security_rules.xml',
        'data/ir_cron_data.xml',
        'views/serum_views.xml',
        'views/menus.xml',
    ],
    'installable': True,
    'application': False,
    'auto_install': False,
}
