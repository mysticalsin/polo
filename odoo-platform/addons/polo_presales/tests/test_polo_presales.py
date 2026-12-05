# -*- coding: utf-8 -*-
import hashlib
import hmac
import json
import math
import uuid

from odoo.exceptions import AccessError, ValidationError
from odoo.tests import HttpCase, TransactionCase, tagged


@tagged('post_install', '-at_install')
class TestPoloPresalesEngine(TransactionCase):
    """Unit tests for zero-sidecar engine, ADR-0004 scorer, 7-rule PII scrubber,
    offline MemOS/Hindsight guardrails, cockpit snapshot, and Settings.
    """

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.company = cls.env.company
        cls.engine = cls.env['polo.presales.engine']
        # Ensure standalone mode (no external URLs configured)
        params = cls.env['ir.config_parameter'].sudo()
        for key in ('polo.hindsight_url', 'polo.engine_url', 'polo.ai_url'):
            params.set_param(key, '')
        params.set_param('polo.mcp_enabled', 'True')

    def test_01_vanilla_crm_coexistence_and_cockpit_snapshot(self):
        """Vanilla res.partner & crm.lead records coexist seamlessly with polo_presales snapshot."""
        partner = self.env['res.partner'].create({
            'name': 'Vanilla Coexistence Corp',
            'is_company': True,
        })
        opp = self.env['crm.lead'].create({
            'name': 'Vanilla Coexistence Deal',
            'type': 'opportunity',
            'partner_id': partner.id,
            'expected_revenue': 125000.0,
            'probability': 50.0,
            'company_id': self.company.id,
        })

        snap = self.engine.get_cockpit_snapshot()
        self.assertEqual(snap['mode'], 'standalone')
        self.assertEqual(snap['company']['id'], self.company.id)
        self.assertTrue(snap['company']['hindsight_bank_id'].startswith('polo-org-'))
        self.assertGreaterEqual(snap['kpis']['open_opportunities'], 1)
        self.assertGreaterEqual(snap['kpis']['total_value_micros'], 125_000_000_000)
        self.assertEqual(snap['serum_status']['mcp_endpoint'], '/polo/mcp')
        self.assertEqual(snap['serum_status']['mcp_tool_count'], 34)
        self.assertTrue(snap['integrations']['mcp_enabled'])
        self.assertFalse(snap['integrations']['hindsight_configured'])
        opp_ids = [o['id'] for o in snap['opportunities']]
        self.assertIn(opp.id, opp_ids)

    def test_02_pure_python_adr0004_noisy_or_and_nfkc_hash(self):
        """Pure-Python Noisy-OR formula & NFKC claim hashing match ADR-0004 verbatim."""
        self.assertEqual(self.engine.score_evidence_noisy_or([]), 0.0)
        self.assertTrue(math.isclose(self.engine.score_evidence_noisy_or([0.5, 0.5]), 0.75, rel_tol=1e-9))
        self.assertTrue(math.isclose(self.engine.score_evidence_noisy_or([0.95, 0.85]), 1.0 - 0.05 * 0.15, rel_tol=1e-9))
        # Clamping out-of-range weights
        self.assertEqual(self.engine.score_evidence_noisy_or([-0.5, 0.0]), 0.0)
        self.assertEqual(self.engine.score_evidence_noisy_or([1.8]), 1.0)

        h1 = self.engine.normalize_and_hash('  ISO-27001:2022 Certified!! ')
        h2 = self.engine.normalize_and_hash('iso 27001 2022 certified')
        self.assertEqual(h1['normalized'], 'iso 27001 2022 certified')
        self.assertEqual(h1['sha256'], h2['sha256'])
        self.assertEqual(len(h1['sha256']), 64)

    def test_03_seven_rule_pii_scrubber(self):
        """Pure-Python 7-rule PII scrubber redacts emails, phones, IBANs, cards, NIR/SSN, tokens, private IPv4s."""
        sample = (
            'Contact alice.dupont@acme-corp.fr or +33 6 12 34 56 78. '
            'IBAN FR76 3000 6000 0112 3456 7890 189. '
            'Card 4532-0151-1283-0366. '
            'SSN 123-45-6789 and NIR 185057800608436. '
            'Auth Bearer superSecretToken12345 and key polo_live_abcdef1234567890abcdef and sk-proj1234567890abcd. '
            'Internal DB 192.168.10.42 and 10.0.4.12.'
        )
        res = self.engine.scrub_pii(sample, use_remote=False)
        self.assertTrue(res['has_pii'])
        self.assertEqual(res['source'], 'local_python')
        redacted = res['redacted_text']
        for secret_val in (
            'alice.dupont@acme-corp.fr',
            '+33 6 12 34 56 78',
            'FR76 3000 6000 0112 3456 7890 189',
            '4532-0151-1283-0366',
            '123-45-6789',
            '185057800608436',
            'superSecretToken12345',
            'polo_live_abcdef1234567890abcdef',
            'sk-proj1234567890abcd',
            '192.168.10.42',
            '10.0.4.12',
        ):
            self.assertNotIn(secret_val, redacted, f'Failed to redact {secret_val}')
        for expected_kind in ('email', 'phone', 'iban', 'credit_card', 'national_id', 'token', 'private_ipv4'):
            self.assertIn(expected_kind, res['counts_by_type'])

    def test_04_offline_memory_retain_recall_gdpr_and_fail_closed_guards(self):
        """Native memory client works offline, scrubs PII, blocks email tags, and fails closed on Tier-D & ai_opt_out."""
        trace_count_before = self.env['polo.memos.trace'].search_count([('company_id', '=', self.company.id)])

        # Fail-closed NDA Tier-D variants: ZERO writes!
        for blocked_tier in ('tier_d_no_ai', 'd', 'tier_d', 'unknown_restricted'):
            with self.assertRaises(AccessError):
                self.engine.memory_retain('Secret bid defense note', nda_tier=blocked_tier)

        # Fail-closed explicit ai_opt_out=True: ZERO writes!
        with self.assertRaises(AccessError):
            self.engine.memory_retain('Secret bid defense note', ai_opt_out=True)

        # Fail-closed partner ai_opt_out=True: ZERO writes!
        opt_out_partner = self.env['res.partner'].create({
            'name': 'OptOut Confidential SA',
            'is_company': True,
            'ai_opt_out': True,
        })
        with self.assertRaises(AccessError):
            self.engine.memory_retain('Partner strategy', partner_id=opt_out_partner.id)

        # Reject email PII ('@') in tags: ZERO writes!
        with self.assertRaises(ValidationError):
            self.engine.memory_retain('Valid note', tags=['owner:alice@acme.com'])

        self.assertEqual(
            self.env['polo.memos.trace'].search_count([('company_id', '=', self.company.id)]),
            trace_count_before,
            'Blocked memory_retain calls must perform ZERO writes to polo.memos.trace.',
        )

        # Valid offline retain -> scrubs PII & creates pending trace
        unique_kw = f'k8s_sovereign_{uuid.uuid4().hex[:8]}'
        retained = self.engine.memory_retain(
            f'Winning architecture {unique_kw} led by jean@client.fr on 10.20.30.40',
            tags=['module:rfp', 'topic:sovereign'],
            nda_tier='standard',
        )
        self.assertEqual(retained['mode'], 'standalone_local')
        self.assertEqual(retained['hindsight_sync_state'], 'pending')
        self.assertTrue(retained['bank_id'].startswith('polo-org-'))
        self.assertNotIn('jean@client.fr', retained['scrubbed_content'])
        self.assertNotIn('10.20.30.40', retained['scrubbed_content'])
        self.assertGreaterEqual(retained['pii_redacted_count'], 2)

        # Offline recall finds the retained memory cleanly
        recalled = self.engine.memory_recall(unique_kw, tags=['topic:sovereign'])
        self.assertEqual(recalled['mode'], 'standalone_local')
        self.assertGreaterEqual(len(recalled['results']), 1)
        self.assertIn(unique_kw, recalled['results'][0]['content'])

        # Fail-closed recall on Tier-D
        with self.assertRaises(AccessError):
            self.engine.memory_recall(unique_kw, nda_tier='tier_d_no_ai')

        # GDPR Art. 17 erasure removes it from future recalls
        erased = self.engine.memory_gdpr_erase(document_ids=[retained['document_id']])
        self.assertEqual(erased['status'], 'erased')
        self.assertGreaterEqual(erased['erased_local_count'], 1)
        recalled_after = self.engine.memory_recall(unique_kw)
        self.assertEqual(len(recalled_after['results']), 0)

    def test_05_res_config_settings_roundtrip_and_health_check(self):
        """res.config.settings persists polo_* parameters, syncs esign/cs params, and runs health check."""
        strong_secret = 'P0loTestSecret_' + ('9a8b7c6d5e4f3a2b' * 2)
        cfg = self.env['res.config.settings'].create({
            'polo_mcp_enabled': True,
            'polo_hindsight_url': '',
            'polo_engine_url': '',
            'polo_ai_url': '',
            'polo_docusign_auth_host': 'account.docusign.com',
            'polo_nps_token_secret': strong_secret,
        })
        cfg.execute()

        params = self.env['ir.config_parameter'].sudo()
        self.assertEqual(params.get_param('polo.docusign_auth_host'), 'account.docusign.com')
        self.assertEqual(params.get_param('polo_esign.docusign_auth_host'), 'account.docusign.com')
        self.assertEqual(params.get_param('polo.nps_token_secret'), strong_secret)
        self.assertEqual(params.get_param('polo_cs.nps_token_secret'), strong_secret)

        action = cfg.action_polo_health_check()
        self.assertEqual(action['type'], 'ir.actions.client')
        self.assertEqual(action['tag'], 'display_notification')
        self.assertIn('Standalone Zero-Sidecar Mode', action['params']['title'])

    def test_06_full_gam_kam_engagement_and_66_feature_cockpit_snapshot(self):
        """Verify get_cockpit_snapshot() returns live GAM, KAM, Engagement, 66 features (F01-F66), and GAM RBAC."""
        from datetime import date, timedelta
        from odoo import fields as odoo_fields

        # Verify first-class GAM security group & RBAC role
        group_gam = self.env.ref('polo_core.group_polo_gam')
        group_kam = self.env.ref('polo_core.group_polo_kam')
        group_mgr = self.env.ref('polo_core.group_polo_manager')
        role_gam = self.env.ref('polo_core.role_gam')
        self.assertIn(group_kam, group_gam.implied_ids)
        self.assertIn(group_gam, group_mgr.implied_ids)
        self.assertEqual(role_gam.code, 'gam')
        self.assertEqual(role_gam.odoo_group_id, group_gam)

        country_fr = self.env.ref('base.fr')
        country_de = self.env.ref('base.de')

        # Global parent + multi-country subsidiary
        global_hq = self.env['res.partner'].create({
            'name': 'GlobalVision Group SA',
            'is_company': True,
            'company_id': self.company.id,
            'is_global_account': True,
            'account_tier': 'top',
            'gam_region_scope': 'global',
            'global_account_owner_id': self.env.user.id,
            'country_id': country_fr.id,
        })
        sub_de = self.env['res.partner'].create({
            'name': 'GlobalVision Germany GmbH',
            'is_company': True,
            'parent_id': global_hq.id,
            'company_id': self.company.id,
            'country_id': country_de.id,
        })

        # Open deals on parent + subsidiary ($3.0M total)
        self.env['crm.lead'].create({
            'name': 'HQ Sovereign Cloud Rollout',
            'type': 'opportunity',
            'company_id': self.company.id,
            'partner_id': global_hq.id,
            'value_micros': 1_200_000_000_000,
        })
        self.env['crm.lead'].create({
            'name': 'Germany Analytics Expansion',
            'type': 'opportunity',
            'company_id': self.company.id,
            'partner_id': sub_de.id,
            'value_micros': 1_800_000_000_000,
        })

        # GAM governance records: contract, upcoming QBR, cross-sell, buying signal
        contract = self.env['polo.contract.agreement'].create({
            'company_id': self.company.id,
            'partner_id': global_hq.id,
            'name': 'Global Master Framework 2026',
            'contract_type': 'framework',
            'global_rebate_bps': 350,
            'status': 'active',
        })
        meeting = self.env['polo.governance.meeting'].create({
            'company_id': self.company.id,
            'partner_id': global_hq.id,
            'title': 'Q4 Executive QBR',
            'meeting_type': 'quarterly_c_level',
            'held_at': odoo_fields.Datetime.now() + timedelta(days=7),
        })
        cross_sell = self.env['polo.cross.sell'].create({
            'company_id': self.company.id,
            'partner_id': sub_de.id,
            'offer_name': 'GenAI Security Assessment',
            'competency': 'Cybersecurity',
            'estimated_value_micros': 450_000_000_000,
            'status': 'open',
        })
        signal = self.env['polo.buying.signal'].create({
            'company_id': self.company.id,
            'partner_id': global_hq.id,
            'title': 'Board approves €50M AI modernization',
            'source': 'sillage',
            'trust_badge': 'verified_external',
        })

        # KAM initiative + session draft + ABC handoff
        init = self.env['polo.kam.initiative'].create({
            'company_id': self.company.id,
            'partner_id': global_hq.id,
            'title': 'AI Factory Modernization',
            'stage': 'initiative',
            'estimated_value_micros': 800_000_000_000,
        })
        init.transition_stage('lead')
        handoff = init.transition_stage('opportunity')['handoff']

        kam_session = self.env['polo.kam.session'].create({
            'company_id': self.company.id,
            'partner_id': global_hq.id,
            'title': 'Munich Exec Sync',
            'source_type': 'manual_paste',
        })
        draft = self.env['polo.kam.session.draft'].create({
            'company_id': self.company.id,
            'partner_id': global_hq.id,
            'session_id': kam_session.id,
            'status': 'pending',
            'note_draft_json': json.dumps({'summary': 'Aligned on Q1 pilot.'}),
        })

        # Engagement records: CS subscription, health score, service case, signature request
        today = date.today()
        sub = self.env['polo.cs.subscription'].create({
            'company_id': self.company.id,
            'partner_id': global_hq.id,
            'plan_name': 'Global Enterprise 360',
            'arr_micros': 600_000_000_000,
            'start_date': today,
            'renewal_date': today + timedelta(days=180),
            'seats': 250,
            'status': 'active',
        })
        health = self.env['polo.cs.health.score'].create({
            'company_id': self.company.id,
            'partner_id': global_hq.id,
            'score': 88,
        })
        case = self.env['polo.service.case'].create({
            'company_id': self.company.id,
            'partner_id': global_hq.id,
            'name': 'SSO SAML Certificate Rotation',
            'priority': 'high',
            'status': 'in_progress',
        })
        sig_req = self.env['polo.signature.request'].create({
            'company_id': self.company.id,
            'partner_id': global_hq.id,
            'name': 'Global DPA Addendum',
            'provider': 'internal',
            'status': 'draft',
        })

        snap = self.engine.get_cockpit_snapshot()

        # Verify GAM live payload & parent-subsidiary rollup
        self.assertGreaterEqual(snap['kpis']['global_accounts_count'], 1)
        self.assertGreaterEqual(snap['kpis']['active_contracts_count'], 1)
        self.assertGreaterEqual(snap['kpis']['upcoming_qbr_count'], 1)
        self.assertGreaterEqual(snap['kpis']['open_buying_signals'], 1)
        gam_by_id = {a['id']: a for a in snap['gam']['global_accounts']}
        self.assertIn(global_hq.id, gam_by_id)
        self.assertEqual(gam_by_id[global_hq.id]['global_subsidiary_count'], 1)
        self.assertEqual(gam_by_id[global_hq.id]['global_open_pipeline_micros'], 3_800_000_000_000)
        self.assertIn('FR', gam_by_id[global_hq.id]['global_countries_summary'])
        self.assertIn('DE', gam_by_id[global_hq.id]['global_countries_summary'])
        self.assertIn(contract.id, [c['id'] for c in snap['gam']['contracts']])
        self.assertIn(meeting.id, [m['id'] for m in snap['gam']['governance_meetings']])
        self.assertIn(cross_sell.id, [x['id'] for x in snap['gam']['cross_sell']])
        self.assertIn(signal.id, [s['id'] for s in snap['gam']['buying_signals']])

        # Verify KAM live payload
        self.assertIn(init.id, [i['id'] for i in snap['kam']['initiatives']])
        self.assertIn(draft.id, [d['id'] for d in snap['kam']['drafts']])
        self.assertIn(handoff.id, [h['id'] for h in snap['kam']['handoffs']])

        # Verify Engagement (CS, Service Desk, E-Sign) live payload
        self.assertGreaterEqual(snap['kpis']['active_subscriptions'], 1)
        self.assertGreaterEqual(snap['kpis']['open_service_cases'], 1)
        self.assertGreaterEqual(snap['kpis']['pending_signatures'], 1)
        self.assertIn(sub.id, [s['id'] for s in snap['engagement']['subscriptions']])
        self.assertIn(health.id, [h['id'] for h in snap['engagement']['health_scores']])
        self.assertIn(case.id, [c['id'] for c in snap['engagement']['service_cases']])
        self.assertIn(sig_req.id, [r['id'] for r in snap['engagement']['signatures']])

        # Verify All-66-Feature Directory (11 domains, exact F01..F66, every res_model exists in Odoo env!)
        directory = snap['feature_directory']
        self.assertEqual(len(directory), 11)
        all_features = [f for dom in directory for f in dom['features']]
        self.assertEqual(len(all_features), 66)
        self.assertEqual(
            {f['code'] for f in all_features},
            {f'F{i:02d}' for i in range(1, 67)},
        )
        for feat in all_features:
            self.assertIn(
                feat['res_model'],
                self.env,
                f"Feature {feat['code']} references uninstalled model {feat['res_model']}",
            )


@tagged('post_install', '-at_install')
class TestPoloPresalesHttpEndpoints(HttpCase):
    """Live HTTP endpoint tests for /polo/mcp (34 tools), /polo/book, /polo/sign, and /polo/nps."""

    def setUp(self):
        super().setUp()
        self.company = self.env.company
        self.admin_user = self.env.ref('base.user_admin')
        self.env['ir.config_parameter'].sudo().set_param('polo.mcp_enabled', 'True')

        # Mint two API keys as admin: full MCP key + KAM-only (non-write) MCP key
        ApiKey = self.env['polo.api.key'].with_user(self.admin_user).with_company(self.company)
        self.full_key = ApiKey.mint_key(
            name=f'Test Full MCP {uuid.uuid4().hex[:6]}',
            scopes=['mcp', 'read', 'write', 'kam'],
        )['raw_key']
        self.kam_only_key = ApiKey.mint_key(
            name=f'Test KAM-Only MCP {uuid.uuid4().hex[:6]}',
            scopes=['mcp', 'read', 'kam'],
        )['raw_key']

    def _mcp_post(self, payload, token=None):
        headers = {'Content-Type': 'application/json'}
        if token is not None:
            headers['Authorization'] = f'Bearer {token}'
        return self.url_open(
            '/polo/mcp',
            data=json.dumps(payload),
            headers=headers,
        )

    def test_01_mcp_auth_rejects_missing_and_invalid_keys(self):
        """POST /polo/mcp returns 401 on missing or invalid Bearer API keys."""
        resp_missing = self._mcp_post({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize'})
        self.assertEqual(resp_missing.status_code, 401)

        resp_bad = self._mcp_post(
            {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize'},
            token='polo_live_forged_invalid_key_000000000000',
        )
        self.assertEqual(resp_bad.status_code, 401)

    def test_02_mcp_initialize_and_exact_34_tools_list(self):
        """POST /polo/mcp initialize & tools/list return exact 34 tools with sales_toolkits_list=read."""
        resp_init = self._mcp_post({'jsonrpc': '2.0', 'id': 1, 'method': 'initialize'}, token=self.full_key)
        self.assertEqual(resp_init.status_code, 200)
        init_body = resp_init.json()
        self.assertEqual(init_body['result']['protocolVersion'], '2025-06-18')
        self.assertEqual(init_body['result']['serverInfo']['name'], 'polo-odoo-native-mcp')

        resp_list = self._mcp_post({'jsonrpc': '2.0', 'id': 2, 'method': 'tools/list'}, token=self.full_key)
        self.assertEqual(resp_list.status_code, 200)
        tools = resp_list.json()['result']['tools']
        self.assertEqual(len(tools), 34)
        scopes_by_name = {t['name']: t['annotations']['scope'] for t in tools}
        self.assertEqual(scopes_by_name['sales_toolkits_list'], 'read')
        self.assertEqual(scopes_by_name['leads.create'], 'write')
        self.assertEqual(scopes_by_name['kam_update_task_status'], 'kam')

    def test_03_mcp_opportunities_list_and_non_hierarchical_scope_denial(self):
        """opportunities.list returns company-scoped opps; [mcp,read,kam] key is denied leads.create."""
        unique_opp_name = f'MCP Live Opp {uuid.uuid4().hex[:8]}'
        self.env['crm.lead'].create({
            'name': unique_opp_name,
            'type': 'opportunity',
            'company_id': self.company.id,
            'value_micros': 45_000_000_000,
        })

        # Company-scoped read succeeds
        resp_opps = self._mcp_post(
            {
                'jsonrpc': '2.0',
                'id': 3,
                'method': 'tools/call',
                'params': {'name': 'opportunities.list', 'arguments': {'search': unique_opp_name}},
            },
            token=self.kam_only_key,
        )
        self.assertEqual(resp_opps.status_code, 200)
        rpc_res = resp_opps.json()['result']
        self.assertFalse(rpc_res['isError'])
        parsed = json.loads(rpc_res['content'][0]['text'])
        self.assertEqual(parsed['count'], 1)
        self.assertEqual(parsed['items'][0]['name'], unique_opp_name)

        # Non-hierarchical scope check: ['mcp','read','kam'] CANNOT call write tool 'leads.create'!
        resp_denied = self._mcp_post(
            {
                'jsonrpc': '2.0',
                'id': 4,
                'method': 'tools/call',
                'params': {'name': 'leads.create', 'arguments': {'name': 'Should Be Blocked'}},
            },
            token=self.kam_only_key,
        )
        self.assertEqual(resp_denied.status_code, 200)
        denied_res = resp_denied.json()['result']
        self.assertTrue(denied_res['isError'])
        self.assertIn('Forbidden', denied_res['content'][0]['text'])

    def test_04_mcp_kam_task_tier_guard_and_proposal_ai_opt_out(self):
        """kam_update_task_status enforces account_tier in (key, top); proposal.draft enforces ai_opt_out."""
        std_partner = self.env['res.partner'].create({
            'name': 'Standard Account Corp',
            'is_company': True,
            'account_tier': 'standard',
            'company_id': self.company.id,
        })
        key_partner = self.env['res.partner'].create({
            'name': 'Strategic Key Account Corp',
            'is_company': True,
            'account_tier': 'key',
            'ai_opt_out': True,
            'company_id': self.company.id,
        })
        proj = self.env['project.project'].create({
            'name': 'KAM Delivery Project',
            'company_id': self.company.id,
        })
        key_initiative = self.env['polo.kam.initiative'].create({
            'company_id': self.company.id,
            'partner_id': key_partner.id,
            'title': 'Cloud Expansion Initiative',
            'stage': 'initiative',
        })
        std_task = self.env['project.task'].create({
            'name': 'Standard Task',
            'project_id': proj.id,
            'company_id': self.company.id,
            'partner_id': std_partner.id,
        })
        key_task = self.env['project.task'].create({
            'name': 'Key Account Task',
            'project_id': proj.id,
            'company_id': self.company.id,
            'partner_id': key_partner.id,
            'kam_initiative_id': key_initiative.id,
            'task_kind': 'kam',
        })
        opt_out_opp = self.env['crm.lead'].create({
            'name': 'Strategic Key Account Corp Transformation',
            'type': 'opportunity',
            'company_id': self.company.id,
            'partner_id': key_partner.id,
            'description': 'Top secret architecture details.',
        })

        # Reject standard-account task update via KAM tool
        resp_std = self._mcp_post(
            {
                'jsonrpc': '2.0',
                'id': 5,
                'method': 'tools/call',
                'params': {'name': 'kam_update_task_status', 'arguments': {'taskId': str(std_task.id), 'status': 'done'}},
            },
            token=self.kam_only_key,
        )
        std_res = resp_std.json()['result']
        self.assertTrue(std_res['isError'], msg=resp_std.text)
        self.assertIn("account_tier in ('key', 'top')", std_res['content'][0]['text'])

        # Allow key-account task update via KAM tool
        resp_key = self._mcp_post(
            {
                'jsonrpc': '2.0',
                'id': 6,
                'method': 'tools/call',
                'params': {'name': 'kam_update_task_status', 'arguments': {'taskId': str(key_task.id), 'status': 'done'}},
            },
            token=self.kam_only_key,
        )
        self.assertFalse(resp_key.json()['result']['isError'], msg=resp_key.text)
        key_task.invalidate_recordset()
        self.assertEqual(key_task.polo_task_status, 'done')

        # proposal.draft redacts partner & blocks external AI when ai_opt_out=True
        resp_prop = self._mcp_post(
            {
                'jsonrpc': '2.0',
                'id': 7,
                'method': 'tools/call',
                'params': {'name': 'proposal.draft', 'arguments': {'opportunityId': str(opt_out_opp.id)}},
            },
            token=self.kam_only_key,
        )
        prop_res = resp_prop.json()['result']
        self.assertFalse(prop_res['isError'])
        prop_data = json.loads(prop_res['content'][0]['text'])
        self.assertTrue(prop_data['aiOptOut'])
        self.assertTrue(prop_data['externalAiBlocked'])
        self.assertNotIn('Strategic Key Account Corp', prop_data['opportunity']['name'])

    def test_05_public_nps_hmac_fail_closed_and_persist(self):
        """/polo/nps/<token> fails closed (401) on forged token and persists polo.cs.nps.response on valid HMAC."""
        secret = 'NpsStrongSecret_' + ('1f2e3d4c5b6a7980' * 2)
        self.env['ir.config_parameter'].sudo().set_param('polo.nps_token_secret', secret)
        self.env['ir.config_parameter'].sudo().set_param('polo_cs.nps_token_secret', secret)

        partner = self.env['res.partner'].create({
            'name': 'NPS Customer Corp',
            'is_company': True,
            'company_id': self.company.id,
        })
        raw_token = f'nps_raw_{uuid.uuid4().hex}'
        token_hash = hmac.new(secret.encode('utf-8'), raw_token.encode('utf-8'), hashlib.sha256).hexdigest()
        survey = self.env['polo.cs.nps.survey'].create({
            'company_id': self.company.id,
            'partner_id': partner.id,
            'contact_email': 'buyer@nps-customer.example',
            'token_hash': token_hash,
            'status': 'sent',
        })

        # Forged token rejected with 401
        resp_forged = self.url_open('/polo/nps/forged-bad-token-123')
        self.assertEqual(resp_forged.status_code, 401)

        # Valid token GET succeeds
        resp_get = self.url_open(f'/polo/nps/{raw_token}')
        self.assertEqual(resp_get.status_code, 200)
        self.assertEqual(resp_get.json()['survey_id'], survey.id)

        # Valid token POST persists polo.cs.nps.response
        resp_post = self.url_open(
            f'/polo/nps/{raw_token}',
            data=json.dumps({'score': 9, 'comment': 'Seamless zero-sidecar install!'}),
            headers={'Content-Type': 'application/json'},
        )
        self.assertEqual(resp_post.status_code, 200)
        body = resp_post.json()
        self.assertEqual(body['status'], 'recorded')
        self.assertEqual(body['category'], 'promoter')
        self.assertEqual(self.env['polo.cs.nps.response'].search_count([('survey_id', '=', survey.id)]), 1)

    def test_06_public_booking_and_esign_endpoints(self):
        """/polo/book/<slug> creates booking+calendar.event; /polo/sign/<token> creates immutable signature event."""
        # Booking 404 on unknown slug
        self.assertEqual(self.url_open('/polo/book/does-not-exist-xyz').status_code, 404)

        slug = f'demo-slot-{uuid.uuid4().hex[:6]}'
        page = self.env['polo.booking.page'].create({
            'company_id': self.company.id,
            'name': 'Pre-Sales Discovery Call',
            'slug': slug,
            'owner_id': self.admin_user.id,
            'duration_minutes': 45,
        })
        self.assertEqual(self.url_open(f'/polo/book/{slug}').status_code, 200)
        book_resp = self.url_open(
            f'/polo/book/{slug}',
            data=json.dumps({
                'attendee_name': 'Claire Martin',
                'attendee_email': 'claire@prospect.example',
                'start_at': '2026-12-15T14:00:00Z',
            }),
            headers={'Content-Type': 'application/json'},
        )
        self.assertEqual(book_resp.status_code, 201)
        book_data = book_resp.json()
        self.assertTrue(book_data['booking_id'])
        self.assertTrue(book_data['calendar_event_id'])
        self.assertEqual(self.env['polo.booking'].search_count([('booking_page_id', '=', page.id)]), 1)

        # E-Sign 404 on unknown token
        self.assertEqual(self.url_open('/polo/sign/unknown-envelope-token').status_code, 404)

        sig_req = self.env['polo.signature.request'].create({
            'company_id': self.company.id,
            'name': 'Mutual NDA Agreement',
            'provider': 'internal',
        })
        self.env['polo.signature.signer'].create({
            'company_id': self.company.id,
            'request_id': sig_req.id,
            'name': 'Claire Martin',
            'email': 'claire@prospect.example',
            'sign_order': 1,
        })
        raw_sign_token = sig_req.action_send()

        sign_get = self.url_open(f'/polo/sign/{raw_sign_token}')
        self.assertEqual(sign_get.status_code, 200)
        self.assertEqual(sign_get.json()['id'], sig_req.id)

        sign_post = self.url_open(
            f'/polo/sign/{raw_sign_token}',
            data=json.dumps({'signer_email': 'claire@prospect.example'}),
            headers={'Content-Type': 'application/json'},
        )
        self.assertEqual(sign_post.status_code, 200)
        self.assertEqual(sign_post.json()['status'], 'signed')
        sig_req.invalidate_recordset()
        self.assertEqual(sig_req.status, 'signed')
        self.assertTrue(any(ev.event_type == 'signed' for ev in sig_req.event_ids))

    def test_07_mcp_kam_list_accounts_includes_gam_accounts_and_rollups(self):
        """POST /polo/mcp kam_list_accounts includes is_global_account=True accounts & GAM hierarchy rollups."""
        gam_parent = self.env['res.partner'].create({
            'name': f'MCP Global Holding {uuid.uuid4().hex[:6]}',
            'is_company': True,
            'company_id': self.company.id,
            'is_global_account': True,
            'account_tier': 'standard',  # Even standard-tier global accounts must appear!
            'gam_region_scope': 'emea',
            'global_account_owner_id': self.admin_user.id,
        })
        gam_sub = self.env['res.partner'].create({
            'name': 'MCP Global Subsidiary DE',
            'is_company': True,
            'parent_id': gam_parent.id,
            'company_id': self.company.id,
        })
        self.env['crm.lead'].create({
            'name': 'MCP Sub Deal',
            'type': 'opportunity',
            'company_id': self.company.id,
            'partner_id': gam_sub.id,
            'value_micros': 750_000_000_000,
        })

        resp = self._mcp_post(
            {
                'jsonrpc': '2.0',
                'id': 77,
                'method': 'tools/call',
                'params': {'name': 'kam_list_accounts', 'arguments': {'limit': 50}},
            },
            token=self.kam_only_key,
        )
        self.assertEqual(resp.status_code, 200)
        rpc_res = resp.json()['result']
        self.assertFalse(rpc_res['isError'], msg=resp.text)
        parsed = json.loads(rpc_res['content'][0]['text'])
        by_id = {item['id']: item for item in parsed['items']}
        self.assertIn(gam_parent.id, by_id)
        gam_entry = by_id[gam_parent.id]
        self.assertTrue(gam_entry['is_global_account'])
        self.assertEqual(gam_entry['gam_region_scope'], 'emea')
        self.assertEqual(gam_entry['global_account_owner'], self.admin_user.name)
        self.assertEqual(gam_entry['global_subsidiary_count'], 1)
        self.assertEqual(gam_entry['global_open_pipeline_micros'], 750_000_000_000)

