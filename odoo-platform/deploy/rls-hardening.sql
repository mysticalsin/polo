-- ============================================================================
-- Polo 360° — Bank-Grade PostgreSQL 16 Multi-Tenant FORCE RLS & Role Hardening
-- ============================================================================
-- Idempotent deployment script for SaaS Pooled & Sovereign Bank On-Premises.
-- Safe to re-run after every Odoo module upgrade (`-u polo_presales`).
-- Vanilla 1-click Odoo 18 Community installations that do NOT apply this script
-- continue functioning unmodified via Odoo ir.rule + application tenant pinning.
--
-- Security Properties Enforced:
--   1. Non-superuser runtime role `polo_app_user` (NOSUPERUSER NOBYPASSRLS)
--      cannot bypass RLS or drop WORM audit triggers.
--   2. WORM compliance tables grant ONLY SELECT + INSERT to `polo_app_user`
--      (UPDATE, DELETE, TRUNCATE are revoked at both privilege and trigger layers).
--   3. Every tenant-scoped `polo_*` table + core CRM tables enforce BOTH
--      `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY` with an
--      `AS RESTRICTIVE` fail-closed policy:
--        company_id = NULLIF(current_setting('app.current_company_id', true), '')::integer
--      When `app.current_company_id` is unset or empty, queries return ZERO rows
--      and writes are rejected (fail-closed under PgBouncer transaction pooling!).
--   4. Odoo bootstrap/system tables (`ir_*`, `res_company`, `res_users`, `bus_bus`,
--      `res_groups*`, `res_currency*`, `res_country*`) are intentionally excluded
--      from scalar tenant RLS so Odoo boot/login/longpolling never break.
-- ============================================================================

-- 1. Provision least-privilege non-superuser roles (idempotent)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'polo_audit_writer') THEN
        CREATE ROLE polo_audit_writer NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'polo_app_user') THEN
        -- Rotate password immediately in production via:
        --   ALTER ROLE polo_app_user WITH PASSWORD '<32-byte-secret>';
        CREATE ROLE polo_app_user
            LOGIN
            NOSUPERUSER
            NOBYPASSRLS
            NOCREATEDB
            NOCREATEROLE
            NOINHERIT
            PASSWORD 'polo_app_local_change_me';
    ELSE
        ALTER ROLE polo_app_user
            NOSUPERUSER
            NOBYPASSRLS
            NOCREATEDB
            NOCREATEROLE
            NOINHERIT;
    END IF;
END
$$;

-- 2. Base schema & table grants for polo_app_user
GRANT USAGE ON SCHEMA public TO polo_app_user;
GRANT USAGE ON SCHEMA public TO polo_audit_writer;

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO polo_app_user;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO polo_app_user;

-- Ensure future tables created by migrator/Odoo inherit least-privilege grants
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO polo_app_user;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO polo_app_user;

-- 3. Strictly lock WORM compliance ledgers to INSERT + SELECT ONLY (no UPDATE/DELETE/TRUNCATE)
DO $$
DECLARE
    worm_tbl TEXT;
    worm_tables TEXT[] := ARRAY[
        'polo_audit_log',
        'polo_gdpr_erasure_log',
        'polo_signature_event',
        'polo_bid_fact_decision',
        'polo_document_template_version'
    ];
BEGIN
    FOREACH worm_tbl IN ARRAY worm_tables LOOP
        IF to_regclass('public.' || worm_tbl) IS NOT NULL THEN
            EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.%I FROM polo_app_user', worm_tbl);
            EXECUTE format('GRANT SELECT, INSERT ON TABLE public.%I TO polo_app_user', worm_tbl);
            EXECUTE format('GRANT SELECT, INSERT ON TABLE public.%I TO polo_audit_writer', worm_tbl);
        END IF;
    END LOOP;
    -- Chain head is mutated ONLY via SECURITY DEFINER trigger public.polo_audit_log_chain_fn()
    -- on INSERT INTO polo_audit_log; polo_app_user gets read-only SELECT for verification/posture.
    IF to_regclass('public.polo_audit_chain_head') IS NOT NULL THEN
        REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.polo_audit_chain_head FROM polo_app_user;
        GRANT SELECT ON TABLE public.polo_audit_chain_head TO polo_app_user;
    END IF;
END
$$;

-- 4a. Narrow SECURITY DEFINER helper so Odoo bootstrap/login identity partners
--     (OdooBot, Public, templates, active tenant's own res_company/res_users partners)
--     remain resolvable under `polo_app_user` while ALL customer/account/contact rows
--     and OTHER tenants' admin/company partners remain strictly fail-closed by
--     `app.current_company_id`.
DO $$
BEGIN
    IF to_regclass('public.res_users') IS NOT NULL
       AND to_regclass('public.res_company') IS NOT NULL THEN
        EXECUTE $fn$
            CREATE OR REPLACE FUNCTION public.polo_is_system_identity_partner(p_partner_id INTEGER)
            RETURNS BOOLEAN
            LANGUAGE sql
            STABLE
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $body$
                SELECT EXISTS (
                    SELECT 1
                      FROM public.res_users u
                     WHERE u.partner_id = p_partner_id
                       AND (
                           u.login IN ('__system__', 'public', 'default', 'portaltemplate')
                           OR u.company_id = NULLIF(current_setting('app.current_company_id', true), '')::integer
                           OR (
                               NULLIF(current_setting('app.current_company_id', true), '') IS NULL
                               AND u.login = 'admin'
                           )
                       )
                ) OR EXISTS (
                    SELECT 1
                      FROM public.res_company c
                     WHERE c.partner_id = p_partner_id
                       AND (
                           c.id = NULLIF(current_setting('app.current_company_id', true), '')::integer
                           OR (
                               NULLIF(current_setting('app.current_company_id', true), '') IS NULL
                               AND c.id = 1
                           )
                       )
                );
            $body$;
        $fn$;
        REVOKE ALL ON FUNCTION public.polo_is_system_identity_partner(INTEGER) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION public.polo_is_system_identity_partner(INTEGER) TO polo_app_user;
    END IF;
END
$$;

-- 4. Enable & FORCE Row-Level Security with AS RESTRICTIVE fail-closed tenant policy
--    across every tenant-scoped `polo_*` table + core CRM tenant tables.
DO $$
DECLARE
    tbl RECORD;
    pol_permissive TEXT;
    pol_restrictive TEXT;
    using_expr TEXT;
    check_expr TEXT;
    excluded_tables TEXT[] := ARRAY[
        'polo_audit_chain_head',
        'polo_rbac_permission'
    ];
BEGIN
    FOR tbl IN
        SELECT c.table_name
        FROM information_schema.columns c
        JOIN pg_class pc ON pc.relname = c.table_name
        JOIN pg_namespace pn ON pn.oid = pc.relnamespace AND pn.nspname = 'public'
        WHERE c.table_schema = 'public'
          AND c.column_name = 'company_id'
          AND pc.relkind IN ('r', 'p')
          AND (
              c.table_name LIKE 'polo\_%' ESCAPE '\'
              OR c.table_name IN ('crm_lead', 'res_partner', 'project_task', 'calendar_event')
          )
          AND NOT (c.table_name = ANY(excluded_tables))
        ORDER BY c.table_name
    LOOP
        pol_permissive := 'polo_rls_tenant_allow_' || tbl.table_name;
        pol_restrictive := 'polo_rls_tenant_restrict_' || tbl.table_name;

        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', tbl.table_name);
        EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', tbl.table_name);

        -- Idempotent recreate of permissive + restrictive policies for polo_app_user
        EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', pol_permissive, tbl.table_name);
        EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', pol_restrictive, tbl.table_name);

        IF tbl.table_name = 'res_partner' THEN
            using_expr :=
                'company_id = NULLIF(current_setting(''app.current_company_id'', true), '''')::integer '
                'OR public.polo_is_system_identity_partner(id)';
            -- Strict write check: NO tenant session may insert or mutate NULL-company rows!
            check_expr :=
                'company_id = NULLIF(current_setting(''app.current_company_id'', true), '''')::integer';
        ELSE
            using_expr := 'company_id = NULLIF(current_setting(''app.current_company_id'', true), '''')::integer';
            check_expr := 'company_id = NULLIF(current_setting(''app.current_company_id'', true), '''')::integer';
        END IF;

        -- Permissive policy grants access ONLY when app.current_company_id matches company_id
        EXECUTE format(
            'CREATE POLICY %I ON public.%I AS PERMISSIVE FOR ALL TO polo_app_user USING (%s) WITH CHECK (%s)',
            pol_permissive, tbl.table_name, using_expr, check_expr
        );

        -- Restrictive policy acts as non-bypassable AND-guard even if another permissive policy is added later
        EXECUTE format(
            'CREATE POLICY %I ON public.%I AS RESTRICTIVE FOR ALL TO polo_app_user USING (%s) WITH CHECK (%s)',
            pol_restrictive, tbl.table_name, using_expr, check_expr
        );
    END LOOP;
END
$$;

-- 5. Narrow SECURITY DEFINER pre-auth lookup for API keys (returns ONLY id + company_id)
DO $$
BEGIN
    IF to_regclass('public.polo_api_key') IS NOT NULL THEN
        EXECUTE $fn$
            CREATE OR REPLACE FUNCTION public.polo_lookup_api_key_company(p_hashed_key TEXT)
            RETURNS TABLE (api_key_id INTEGER, tenant_company_id INTEGER)
            LANGUAGE sql
            STABLE
            SECURITY DEFINER
            SET search_path = pg_catalog, public
            AS $body$
                SELECT k.id, k.company_id
                FROM public.polo_api_key k
                WHERE k.hashed_key = p_hashed_key
                  AND k.active = TRUE
                  AND k.revoked_at IS NULL
                  AND (k.expires_at IS NULL OR k.expires_at > NOW())
                LIMIT 1;
            $body$;
        $fn$;
        REVOKE ALL ON FUNCTION public.polo_lookup_api_key_company(TEXT) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION public.polo_lookup_api_key_company(TEXT) TO polo_app_user;
    END IF;
END
$$;

-- 6. Verification view: inspect RLS status across all protected tenant tables
CREATE OR REPLACE VIEW public.polo_rls_posture_v AS
SELECT
    c.relname AS table_name,
    c.relrowsecurity AS rls_enabled,
    c.relforcerowsecurity AS rls_forced,
    (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid) AS policy_count
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relkind IN ('r', 'p')
  AND (
      c.relname LIKE 'polo\_%' ESCAPE '\'
      OR c.relname IN ('crm_lead', 'res_partner', 'project_task', 'calendar_event')
  )
ORDER BY c.relname;

GRANT SELECT ON public.polo_rls_posture_v TO polo_app_user;
