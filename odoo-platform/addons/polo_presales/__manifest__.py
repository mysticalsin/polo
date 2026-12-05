# -*- coding: utf-8 -*-
{
    'name': 'Polo 360° — PreSales, GAM & KAM Suite',
    'version': '18.0.1.0.0',
    'category': 'Sales/CRM',
    'summary': 'PreSales, GAM (Global Account Management), KAM (Key Account Management), RFP Automation, Account Intel 360°, Customer Success, E-Sign, Comms, SERUM AI Governance & Hindsight Memory — 100% Plug-and-Play on Odoo 18.',
    'description': """
Polo 360° — PreSales, GAM & KAM Suite (1-Click Plug-and-Play Odoo 18 App)
=========================================================================

Drop ``odoo-platform/addons/`` into any Odoo 18.0 Community, Enterprise, or Odoo.sh
instance and click **Install** on **Polo 360° — PreSales, GAM & KAM Suite**:

- Zero ``pip install`` requirements (100% Python stdlib + built-in Odoo 18 packages).
- Zero mandatory external sidecars (no Go, Rust, FastAPI, React server, Nginx, or pgvector required).
- Complete 7-Tab Native In-Odoo OWL 2 Cockpit covering PreSales, GAM, KAM, RFP & BidFacts, Customer Success / E-Sign / Comms, Memory & SERUM, and a 1-click Searchable Directory of all 66 Polo features (``F01``–``F66``).
- Global Account Management (GAM): multi-country parent/subsidiary hierarchy rollups, Global Contracts & Rebates, QBR/Comitology Governance, Cross-Sell Whitespace, and Buying Signals.
- Key Account Management (KAM): 4-stage Initiatives with atomic CRM Opportunity & ABC/OM Handoff minting, strictly human-gated Session Draft approvals, Consultants, and Prospections.
- Native Pure-Python ADR-0004 Noisy-OR Evidence Scorer & 7-Rule PII Scrubber.
- Native In-Odoo MemOS / Hindsight Client (fail-closed NDA Tier-D & ai_opt_out guards; works 100% offline or accelerated with Hindsight).
- Native Odoo-Hosted 34-Tool MCP Server (``POST /polo/mcp``) + Public Booking (``/polo/book/<slug>``), E-Sign (``/polo/sign/<token>``), and Fail-Closed HMAC NPS (``/polo/nps/<token>``).
- Optional external acceleration (Rust ``polo-engine``, Python ``polo-ai``, Hindsight) configurable in Odoo Settings without touching code.
    """,
    'author': 'Polo PreSales Engineering',
    'website': 'https://github.com/mysticalsin/polo',
    'license': 'LGPL-3',
    'depends': [
        'polo_core',
        'polo_bid',
        'polo_rfp',
        'polo_kam',
        'polo_account_intel',
        'polo_serum',
        'polo_comms',
        'polo_esign',
        'polo_cs',
        'web',
    ],
    'data': [
        'security/ir.model.access.csv',
        'views/res_config_settings_views.xml',
        'views/polo_presales_views.xml',
    ],
    'assets': {
        'web.assets_backend': [
            'polo_presales/static/src/cockpit/polo_cockpit.scss',
            'polo_presales/static/src/cockpit/polo_cockpit.xml',
            'polo_presales/static/src/cockpit/polo_cockpit.js',
        ],
    },
    'installable': True,
    'application': True,
    'auto_install': False,
}
