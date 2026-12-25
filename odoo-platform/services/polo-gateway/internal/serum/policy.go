package serum

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/odoo"
)

// All 8 SERUM UI surfaces (+ retrieval = 9 canonical domains matching polo_serum).
const (
	SurfaceAgents            = "agents"
	SurfaceLoops             = "loops"
	SurfaceModelRouter       = "model_router"
	SurfaceTools             = "tools"
	SurfaceConnectors        = "connectors"
	SurfacePromptLibrary     = "prompt_library"
	SurfaceEvalsQualityGates = "evals_quality_gates"
	SurfaceDustMCPGateway    = "dust_mcp_gateway"
	SurfaceRetrieval         = "retrieval"
)

// AllSurfaces lists all 8 core SERUM surfaces plus retrieval.
var AllSurfaces = []string{
	SurfaceAgents,
	SurfaceLoops,
	SurfaceModelRouter,
	SurfaceTools,
	SurfaceConnectors,
	SurfacePromptLibrary,
	SurfaceEvalsQualityGates,
	SurfaceDustMCPGateway,
	SurfaceRetrieval,
}

// MCPToolScopes is the single canonical 34-tool manifest shared by the MCP server and SERUM evaluator.
// Fixes legacy SERUM bug: sales_toolkits_list is explicitly 'read' (NOT misclassified as 'write'!).
var MCPToolScopes = map[string]string{
	// 19 legacy/core tools
	"opportunities.list":  "read",
	"opportunities.get":   "read",
	"opportunity.update":  "write",
	"contacts.list":       "read",
	"contacts.get":        "read",
	"contacts.create":     "write",
	"tasks.create":        "write",
	"tasks.list":          "read",
	"tasks.update":        "write",
	"proposal.draft":      "read",
	"spotlight_ref":       "read",
	"leads.list":          "read",
	"leads.get":           "read",
	"leads.create":        "write",
	"leads.update":        "write",
	"leads.convert":       "write",
	"notes.list":          "read",
	"notes.create":        "write",
	"sales_toolkits_list": "read",
	// 7 canonical crm_* tools
	"crm_search_companies":  "read",
	"crm_create_deal":       "write",
	"crm_update_deal":       "write",
	"crm_enrich_company":    "write",
	"crm_list_activities":   "read",
	"crm_create_activity":   "write",
	"crm_generate_insights": "read",
	// 8 kam_* tools
	"kam_list_accounts":         "read",
	"kam_list_initiatives":      "read",
	"kam_ingest_transcript":     "kam",
	"kam_propose_session_draft": "kam",
	"kam_update_task_status":    "kam",
	"kam_get_kpis":              "read",
	"kam_read_prospections":     "read",
	"kam_log_prospection":       "kam",
}

// IsAllowedAutonomy enforces a CLOSED allowlist (ADR-0003): ONLY `propose_only`
// (or legacy hyphenated `propose-only`) is permitted; every other value fails closed!
func IsAllowedAutonomy(raw string) bool {
	norm := strings.ToLower(strings.TrimSpace(raw))
	return norm == "" || norm == "propose_only" || norm == "propose-only"
}

var (
	secretKeyRe = regexp.MustCompile(`(?i)(api[_-]?key|password|passwd|private[_-]?key|credential|secret|access[_-]?token|refresh[_-]?token|bearer[_-]?token)$`)
	allowedSecretRefKeys = map[string]bool{
		"secretRef": true, "secretRefs": true, "secretReference": true, "secretReferences": true,
		"secret_ref": true, "secret_refs": true, "secret_reference": true, "secret_references": true,
		"hasSecret": true, "secretConfigured": true, "has_secret": true, "secret_configured": true,
	}
	rawSecretPatterns = []*regexp.Regexp{
		regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{8,}`),
		regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{6,}`),
		regexp.MustCompile(`-----BEGIN\s+[A-Z0-9 ]*`),
		regexp.MustCompile(`\bwhsec_[A-Za-z0-9_-]{8,}`),
		regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{8,}`),
		regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{16,}`),
		regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		regexp.MustCompile(`(?i)\b(?:api[_-]?key|secret|password|token)\s*[:=]\s*['"]?[A-Za-z0-9._~+/=-]{8,}`),
	}
)

// AssertNoRawSecretMaterial blocks plaintext secrets in SERUM config payloads (matching polo_serum).
func AssertNoRawSecretMaterial(v any) error {
	var violations []string
	var walk func(val any, path string)
	walk = func(val any, path string) {
		switch tv := val.(type) {
		case map[string]any:
			for k, child := range tv {
				nextPath := k
				if path != "" {
					nextPath = path + "." + k
				}
				if secretKeyRe.MatchString(k) && !allowedSecretRefKeys[k] {
					violations = append(violations, nextPath)
				}
				walk(child, nextPath)
			}
		case []any:
			for i, item := range tv {
				walk(item, fmt.Sprintf("%s[%d]", path, i))
			}
		case string:
			for _, re := range rawSecretPatterns {
				if re.MatchString(tv) {
					violations = append(violations, path+"(raw_secret_value)")
					break
				}
			}
		}
	}
	walk(v, "")
	if len(violations) > 0 {
		return fmt.Errorf("raw secret material prohibited in SERUM config at: %s", strings.Join(violations, ", "))
	}
	return nil
}

// PolicyRecord represents an active published SERUM config version.
type PolicyRecord struct {
	VersionID   int            `json:"versionId"`
	CompanyID   int            `json:"companyId"`
	Environment string         `json:"environment"`
	ConfigKey   string         `json:"configKey"`
	PolicyName  string         `json:"policyName"`
	Config      map[string]any `json:"config"`
}

// Decision is the deterministic outcome of a fail-closed SERUM runtime evaluation.
type Decision struct {
	Allowed     bool   `json:"allowed"`
	Status      string `json:"status"` // allowed | denied | disabled | not_configured
	Code        string `json:"code,omitempty"`
	Reason      string `json:"reason"`
	ConfigKey   string `json:"configKey"`
	Environment string `json:"environment"`
	Subject     string `json:"subject"`
	Scope       string `json:"scope,omitempty"`
	DryRun      bool   `json:"dryRun,omitempty"`
	VersionID   int    `json:"versionId,omitempty"`
}

// PolicyStore fetches the active published policy for (companyID, env, configKey, policyName).
type PolicyStore interface {
	GetActivePolicy(ctx context.Context, companyID int, env, configKey, policyName string) (*PolicyRecord, error)
	HasFreshConnectorTest(ctx context.Context, companyID int, connectorKey string, maxAge time.Duration) (bool, error)
}

// InMemoryPolicyStore is a fast, lock-light policy store for tests, benchmarks, and dev seeding.
type InMemoryPolicyStore struct {
	mu             sync.RWMutex
	policies       map[string]*PolicyRecord
	connectorTests map[string]time.Time
}

func NewInMemoryPolicyStore() *InMemoryPolicyStore {
	return &InMemoryPolicyStore{
		policies:       make(map[string]*PolicyRecord),
		connectorTests: make(map[string]time.Time),
	}
}

func storeKey(companyID int, env, configKey, policyName string) string {
	if policyName == "" {
		policyName = "default"
	}
	return fmt.Sprintf("%d:%s:%s:%s", companyID, env, configKey, policyName)
}

func (s *InMemoryPolicyStore) PutPolicy(rec PolicyRecord) error {
	if err := AssertNoRawSecretMaterial(rec.Config); err != nil {
		return err
	}
	if rec.PolicyName == "" {
		rec.PolicyName = "default"
	}
	cp := rec
	s.mu.Lock()
	s.policies[storeKey(rec.CompanyID, rec.Environment, rec.ConfigKey, rec.PolicyName)] = &cp
	s.mu.Unlock()
	return nil
}

func (s *InMemoryPolicyStore) RecordConnectorTest(companyID int, connectorKey string, testedAt time.Time) {
	s.mu.Lock()
	s.connectorTests[fmt.Sprintf("%d:%s", companyID, connectorKey)] = testedAt
	s.mu.Unlock()
}

func (s *InMemoryPolicyStore) GetActivePolicy(_ context.Context, companyID int, env, configKey, policyName string) (*PolicyRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if policyName != "" {
		if rec, ok := s.policies[storeKey(companyID, env, configKey, policyName)]; ok {
			return rec, nil
		}
	}
	if rec, ok := s.policies[storeKey(companyID, env, configKey, "default")]; ok {
		return rec, nil
	}
	return nil, nil
}

func (s *InMemoryPolicyStore) HasFreshConnectorTest(_ context.Context, companyID int, connectorKey string, maxAge time.Duration) (bool, error) {
	s.mu.RLock()
	testedAt, ok := s.connectorTests[fmt.Sprintf("%d:%s", companyID, connectorKey)]
	s.mu.RUnlock()
	if !ok {
		return false, nil
	}
	return time.Since(testedAt) <= maxAge, nil
}

// OdooRedisPolicyStore backs SERUM evaluation with Odoo `polo.serum.config.version` + tenant-prefixed Redis cache + bounded L1.
type OdooRedisPolicyStore struct {
	Odoo     odoo.Client
	Redis    *redis.Client
	CacheTTL time.Duration
	Fallback PolicyStore

	mu             sync.RWMutex
	l1Cache        map[string]cachedPolicy
	connectorCache map[string]cachedConnectorTest
}

type cachedPolicy struct {
	rec       *PolicyRecord
	missing   bool
	expiresAt time.Time
}

type cachedConnectorTest struct {
	fresh     bool
	expiresAt time.Time
}

func NewOdooRedisPolicyStore(odooClient odoo.Client, redisClient *redis.Client, fallback PolicyStore) *OdooRedisPolicyStore {
	return &OdooRedisPolicyStore{
		Odoo:           odooClient,
		Redis:          redisClient,
		CacheTTL:       30 * time.Second,
		Fallback:       fallback,
		l1Cache:        make(map[string]cachedPolicy),
		connectorCache: make(map[string]cachedConnectorTest),
	}
}

func tenantSerumRedisKey(companyID int, k string) string {
	return fmt.Sprintf("tenant:%d:serum:%s", companyID, k)
}

// Invalidate removes cached SERUM entries for a company and broadcasts cross-replica eviction on Redis Pub/Sub.
func (s *OdooRedisPolicyStore) Invalidate(ctx context.Context, companyID int) {
	prefix := fmt.Sprintf("%d:", companyID)
	s.mu.Lock()
	for k := range s.l1Cache {
		if strings.HasPrefix(k, prefix) {
			delete(s.l1Cache, k)
		}
	}
	for k := range s.connectorCache {
		if strings.HasPrefix(k, prefix) {
			delete(s.connectorCache, k)
		}
	}
	s.mu.Unlock()
	if s.Redis != nil {
		iter := s.Redis.Scan(ctx, 0, fmt.Sprintf("tenant:%d:serum:*", companyID), 200).Iterator()
		for iter.Next(ctx) {
			_ = s.Redis.Del(ctx, iter.Val()).Err()
		}
		_ = s.Redis.Publish(ctx, "polo:inv:serum", fmt.Sprintf("%d", companyID)).Err()
	}
}

func (s *OdooRedisPolicyStore) GetActivePolicy(ctx context.Context, companyID int, env, configKey, policyName string) (*PolicyRecord, error) {
	k := storeKey(companyID, env, configKey, policyName)

	s.mu.RLock()
	if entry, ok := s.l1Cache[k]; ok && time.Now().Before(entry.expiresAt) {
		s.mu.RUnlock()
		if entry.missing {
			return nil, nil
		}
		return entry.rec, nil
	}
	s.mu.RUnlock()

	rKey := tenantSerumRedisKey(companyID, k)
	if s.Redis != nil {
		if raw, err := s.Redis.Get(ctx, rKey).Bytes(); err == nil && len(raw) > 0 {
			if string(raw) == `{"_missing":true}` {
				s.putL1Negative(k)
				return nil, nil
			}
			var rec PolicyRecord
			if json.Unmarshal(raw, &rec) == nil {
				s.putL1(k, &rec)
				return &rec, nil
			}
		}
	}

	if s.Odoo != nil {
		domain := []any{
			[]any{"company_id", "=", companyID},
			[]any{"environment", "=", env},
			[]any{"config_key", "=", configKey},
			[]any{"status", "=", "published"},
		}
		if policyName != "" && policyName != "default" {
			domain = append(domain, []any{"policy_name", "in", []string{policyName, "default"}})
		}
		rows, err := s.Odoo.SearchRead(ctx, companyID, "polo.serum.config.version", domain, odoo.SearchOptions{
			Fields: []string{"id", "company_id", "environment", "config_key", "policy_name", "config_json"},
			Order:  "published_at desc, version_number desc, id desc",
			Limit:  5,
		})
		if err == nil && len(rows) > 0 {
			var chosen map[string]any
			for _, row := range rows {
				if pn, _ := row["policy_name"].(string); policyName != "" && pn == policyName {
					chosen = row
					break
				}
			}
			if chosen == nil {
				chosen = rows[0]
			}
			rec := parseOdooPolicyRow(chosen, companyID, env, configKey)
			s.cacheBoth(ctx, companyID, k, rec)
			return rec, nil
		}
		if err == nil && s.Fallback == nil {
			s.putL1Negative(k)
			if s.Redis != nil {
				_ = s.Redis.Set(ctx, rKey, `{"_missing":true}`, 10*time.Second).Err()
			}
			return nil, nil
		}
	}

	if s.Fallback != nil {
		rec, err := s.Fallback.GetActivePolicy(ctx, companyID, env, configKey, policyName)
		if err == nil && rec != nil {
			s.putL1(k, rec)
			return rec, nil
		}
		return nil, err
	}
	return nil, nil
}

func (s *OdooRedisPolicyStore) HasFreshConnectorTest(ctx context.Context, companyID int, connectorKey string, maxAge time.Duration) (bool, error) {
	ck := fmt.Sprintf("%d:%s", companyID, connectorKey)
	s.mu.RLock()
	if entry, ok := s.connectorCache[ck]; ok && time.Now().Before(entry.expiresAt) {
		s.mu.RUnlock()
		return entry.fresh, nil
	}
	s.mu.RUnlock()

	if s.Odoo != nil {
		cutoff := time.Now().UTC().Add(-maxAge).Format("2006-01-02 15:04:05")
		cnt, err := s.Odoo.SearchCount(ctx, companyID, "polo.serum.connector.test", []any{
			[]any{"company_id", "=", companyID},
			[]any{"connector_key", "=", connectorKey},
			[]any{"passed", "=", true},
			[]any{"tested_at", ">=", cutoff},
		})
		if err == nil {
			fresh := cnt > 0
			s.mu.Lock()
			if len(s.connectorCache) > 5000 {
				s.connectorCache = make(map[string]cachedConnectorTest)
			}
			s.connectorCache[ck] = cachedConnectorTest{fresh: fresh, expiresAt: time.Now().Add(60 * time.Second)}
			s.mu.Unlock()
			return fresh, nil
		}
	}
	if s.Fallback != nil {
		return s.Fallback.HasFreshConnectorTest(ctx, companyID, connectorKey, maxAge)
	}
	return false, nil
}

func (s *OdooRedisPolicyStore) putL1(k string, rec *PolicyRecord) {
	s.mu.Lock()
	if len(s.l1Cache) > 10000 {
		s.l1Cache = make(map[string]cachedPolicy)
	}
	s.l1Cache[k] = cachedPolicy{rec: rec, expiresAt: time.Now().Add(s.CacheTTL)}
	s.mu.Unlock()
}

func (s *OdooRedisPolicyStore) putL1Negative(k string) {
	s.mu.Lock()
	if len(s.l1Cache) > 10000 {
		s.l1Cache = make(map[string]cachedPolicy)
	}
	s.l1Cache[k] = cachedPolicy{missing: true, expiresAt: time.Now().Add(10 * time.Second)}
	s.mu.Unlock()
}

func (s *OdooRedisPolicyStore) cacheBoth(ctx context.Context, companyID int, k string, rec *PolicyRecord) {
	s.putL1(k, rec)
	if s.Redis != nil && rec != nil {
		if raw, err := json.Marshal(rec); err == nil {
			_ = s.Redis.Set(ctx, tenantSerumRedisKey(companyID, k), raw, s.CacheTTL).Err()
		}
	}
}

func parseOdooPolicyRow(row map[string]any, companyID int, env, configKey string) *PolicyRecord {
	cfg := map[string]any{}
	if raw, ok := row["config_json"].(string); ok && raw != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	verID := 0
	if f, ok := row["id"].(float64); ok {
		verID = int(f)
	} else if i, ok := row["id"].(int); ok {
		verID = i
	}
	pName, _ := row["policy_name"].(string)
	return &PolicyRecord{
		VersionID:   verID,
		CompanyID:   companyID,
		Environment: env,
		ConfigKey:   configKey,
		PolicyName:  pName,
		Config:      cfg,
	}
}

// Evaluator implements fail-closed SERUM runtime policy enforcement across all 8 surfaces.
type Evaluator struct {
	Store       PolicyStore
	DefaultEnv  string
}

// NewEvaluator creates a SERUM policy evaluator.
func NewEvaluator(store PolicyStore, defaultEnv string) *Evaluator {
	if defaultEnv == "" {
		defaultEnv = "dev"
	}
	return &Evaluator{Store: store, DefaultEnv: defaultEnv}
}

func (e *Evaluator) resolveEnv(env string) string {
	if env == "dev" || env == "staging" || env == "production" {
		return env
	}
	return e.DefaultEnv
}

// EvaluateTool enforces fail-closed MCP tool policy.
func (e *Evaluator) EvaluateTool(ctx context.Context, companyID int, env, toolName string, dryRun bool) Decision {
	resolvedEnv := e.resolveEnv(env)
	scope, known := MCPToolScopes[toolName]
	if !known {
		scope = "write" // unknown tools fail safe as write
	}
	base := Decision{
		ConfigKey:   SurfaceTools,
		Environment: resolvedEnv,
		Subject:     toolName,
		Scope:       scope,
		DryRun:      dryRun,
	}
	if e.Store == nil {
		base.Status = "not_configured"
		base.Code = "SERUM_STORE_UNAVAILABLE"
		base.Reason = "SERUM policy store unavailable (fail-closed)"
		return base
	}
	rec, err := e.Store.GetActivePolicy(ctx, companyID, resolvedEnv, SurfaceTools, "")
	if err != nil {
		base.Status = "denied"
		base.Code = "SERUM_LOOKUP_ERROR"
		base.Reason = fmt.Sprintf("SERUM policy lookup failed (fail-closed): %v", err)
		return base
	}
	if rec == nil {
		base.Status = "not_configured"
		base.Code = "SERUM_NOT_CONFIGURED"
		base.Reason = "No active SERUM Tools policy is published."
		return base
	}
	base.VersionID = rec.VersionID
	cfg := rec.Config
	if !getBool(cfg, false, "enabled") {
		base.Status = "disabled"
		base.Code = "SERUM_DISABLED"
		base.Reason = "SERUM Tools policy is published but disabled."
		return base
	}
	registryMode := getString(cfg, "explicit_allowlist", "registryMode", "registry_mode")
	if registryMode != "explicit_allowlist" {
		base.Status = "denied"
		base.Code = "SERUM_REGISTRY_MODE_INVALID"
		base.Reason = "Tool registry must use explicit_allowlist mode."
		return base
	}
	if !containsInConfigList(cfg, toolName, "allowedTools", "allowed_tools") {
		base.Status = "denied"
		base.Code = "SERUM_TOOL_NOT_ALLOWLISTED"
		base.Reason = fmt.Sprintf("Tool %q is not in the active SERUM allowlist.", toolName)
		return base
	}

	switch scope {
	case "write":
		allowWrite := getBool(cfg, false, "allowWriteTools", "allow_write_tools")
		if !allowWrite {
			base.Status = "denied"
			base.Code = "SERUM_WRITE_DISABLED"
			base.Reason = "Write tools are disabled by the active SERUM policy."
			return base
		}
		requireDryRun := getBool(cfg, true, "requireDryRunForWriteTools", "require_dry_run_for_write_tools")
		if requireDryRun && !dryRun {
			base.Status = "denied"
			base.Code = "SERUM_DRY_RUN_REQUIRED"
			base.Reason = "Write tools require dryRun=true under the active SERUM policy."
			return base
		}
	case "kam":
		allowKam := getBool(cfg, true, "allowKamStagingTools", "allow_kam_staging_tools")
		if !allowKam {
			base.Status = "denied"
			base.Code = "SERUM_KAM_STAGING_DISABLED"
			base.Reason = "KAM staging tools are disabled by the active SERUM policy."
			return base
		}
	}

	base.Allowed = true
	base.Status = "allowed"
	base.Reason = "Tool call is allowed by the active SERUM policy."
	return base
}

// EvaluateAgent enforces ADR-0003 fail-closed agent policy using closed propose_only allowlist.
func (e *Evaluator) EvaluateAgent(ctx context.Context, companyID int, env, agentID string, approvalConfirmed bool, activeRuns int) Decision {
	resolvedEnv := e.resolveEnv(env)
	base := Decision{
		ConfigKey:   SurfaceAgents,
		Environment: resolvedEnv,
		Subject:     agentID,
	}
	if e.Store == nil {
		base.Status = "not_configured"
		base.Reason = "SERUM policy store unavailable (fail-closed)"
		return base
	}
	rec, err := e.Store.GetActivePolicy(ctx, companyID, resolvedEnv, SurfaceAgents, "")
	if err != nil || rec == nil {
		base.Status = "not_configured"
		base.Code = "SERUM_NOT_CONFIGURED"
		base.Reason = "No active SERUM Agents policy is published."
		return base
	}
	base.VersionID = rec.VersionID
	cfg := rec.Config
	if !getBool(cfg, false, "enabled") {
		base.Status = "disabled"
		base.Code = "SERUM_DISABLED"
		base.Reason = "SERUM Agents policy is published but disabled."
		return base
	}
	humanApprovalRequired := getBool(cfg, true, "humanApprovalRequired", "human_approval_required")
	if !humanApprovalRequired || !approvalConfirmed {
		base.Status = "denied"
		base.Code = "SERUM_HUMAN_APPROVAL_REQUIRED"
		base.Reason = "Human approval confirmation is required before an agent run can start."
		return base
	}
	autonomy := getString(cfg, "propose_only", "autonomy")
	if !IsAllowedAutonomy(autonomy) {
		base.Status = "denied"
		base.Code = "SERUM_AUTONOMY_BLOCKED"
		base.Reason = "Only propose_only agent autonomy is permitted by runtime policy (closed allowlist)."
		return base
	}
	allowedAgentIDs := getStringSlice(cfg, "allowedAgentIds", "allowed_agent_ids")
	if !containsString(allowedAgentIDs, agentID) {
		base.Status = "denied"
		base.Code = "SERUM_AGENT_NOT_ALLOWLISTED"
		base.Reason = fmt.Sprintf("Agent %q is not in the active SERUM allowlist.", agentID)
		return base
	}
	maxConcurrent := getInt(cfg, 0, "maxConcurrentRuns", "max_concurrent_runs")
	if maxConcurrent <= 0 || activeRuns >= maxConcurrent {
		base.Status = "denied"
		base.Code = "SERUM_CONCURRENCY_EXHAUSTED"
		base.Reason = "Agent concurrency cap is exhausted."
		return base
	}
	base.Allowed = true
	base.Status = "allowed"
	base.Reason = "Agent run is allowed by the active SERUM policy."
	return base
}

// EvaluateConnector enforces fail-closed external connector policy including 30-day test evidence.
func (e *Evaluator) EvaluateConnector(ctx context.Context, companyID int, env, connectorKey string, writeRequested, approvalConfirmed, isProbe bool) Decision {
	resolvedEnv := e.resolveEnv(env)
	base := Decision{
		ConfigKey:   SurfaceConnectors,
		Environment: resolvedEnv,
		Subject:     connectorKey,
	}
	if e.Store == nil {
		base.Status = "not_configured"
		base.Reason = "SERUM policy store unavailable (fail-closed)"
		return base
	}
	rec, err := e.Store.GetActivePolicy(ctx, companyID, resolvedEnv, SurfaceConnectors, connectorKey)
	if err != nil || rec == nil {
		base.Status = "not_configured"
		base.Code = "SERUM_NOT_CONFIGURED"
		base.Reason = "No active SERUM Connectors policy is published."
		return base
	}
	base.VersionID = rec.VersionID
	cfg := rec.Config
	if !getBool(cfg, false, "enabled") {
		base.Status = "disabled"
		base.Code = "SERUM_DISABLED"
		base.Reason = "SERUM Connectors policy is published but disabled."
		return base
	}
	secretRefs := getStringSlice(cfg, "secretRefs", "secret_refs")
	if len(secretRefs) == 0 {
		base.Status = "denied"
		base.Code = "SERUM_SECRET_REFS_REQUIRED"
		base.Reason = "Enabled connector policy requires secret references."
		return base
	}
	if _, hasAllow := cfg["allowedConnectors"]; hasAllow || cfg["allowed_connectors"] != nil {
		allowed := getStringSlice(cfg, "allowedConnectors", "allowed_connectors")
		if !containsString(allowed, connectorKey) {
			base.Status = "denied"
			base.Code = "SERUM_CONNECTOR_NOT_ALLOWLISTED"
			base.Reason = fmt.Sprintf("Connector %q is not in the active SERUM allowlist.", connectorKey)
			return base
		}
	}
	requireTest := getBool(cfg, true, "requireConnectionTest", "require_connection_test")
	if requireTest && !isProbe {
		fresh, err := e.Store.HasFreshConnectorTest(ctx, companyID, connectorKey, 30*24*time.Hour)
		if err != nil || !fresh {
			base.Status = "denied"
			base.Code = "SERUM_CONNECTOR_TEST_REQUIRED"
			base.Reason = "Connector execution requires fresh (<30d) passing connection-test evidence."
			return base
		}
	}
	mode := getString(cfg, "read_only", "connectorMode", "connector_mode")
	switch mode {
	case "read_only", "manual_sync", "draft_write":
		if writeRequested {
			base.Status = "denied"
			base.Code = "SERUM_CONNECTOR_WRITE_BLOCKED"
			base.Reason = fmt.Sprintf("Connector mode %q blocks external write operations.", mode)
			return base
		}
	case "approved_write":
		if writeRequested && !approvalConfirmed {
			base.Status = "denied"
			base.Code = "SERUM_CONNECTOR_APPROVAL_REQUIRED"
			base.Reason = "Connector write operations require explicit approval confirmation."
			return base
		}
	default:
		base.Status = "denied"
		base.Code = "SERUM_CONNECTOR_MODE_UNSAFE"
		base.Reason = "Connector mode is not safe for runtime use."
		return base
	}
	base.Allowed = true
	base.Status = "allowed"
	base.Reason = "Connector operation is allowed by the active SERUM policy."
	return base
}

// EvaluateSurface evaluates any of the 8 SERUM surfaces (loops, model_router, prompt_library,
// evals_quality_gates, dust_mcp_gateway, retrieval, or dispatches to agents/tools/connectors).
func (e *Evaluator) EvaluateSurface(ctx context.Context, companyID int, env, surface, subject string, attrs map[string]any) Decision {
	switch surface {
	case SurfaceTools:
		dryRun, _ := attrs["dryRun"].(bool)
		return e.EvaluateTool(ctx, companyID, env, subject, dryRun)
	case SurfaceAgents:
		approved, _ := attrs["approvalConfirmed"].(bool)
		activeRuns := getInt(attrs, 0, "activeRuns", "active_runs")
		return e.EvaluateAgent(ctx, companyID, env, subject, approved, activeRuns)
	case SurfaceConnectors:
		writeReq, _ := attrs["writeRequested"].(bool)
		approved, _ := attrs["approvalConfirmed"].(bool)
		isProbe, _ := attrs["connectionTestProbe"].(bool)
		return e.EvaluateConnector(ctx, companyID, env, subject, writeReq, approved, isProbe)
	}

	resolvedEnv := e.resolveEnv(env)
	base := Decision{
		ConfigKey:   surface,
		Environment: resolvedEnv,
		Subject:     subject,
	}
	if !isKnownSurface(surface) {
		base.Status = "denied"
		base.Code = "SERUM_UNKNOWN_SURFACE"
		base.Reason = fmt.Sprintf("Unknown SERUM surface %q.", surface)
		return base
	}
	if e.Store == nil {
		base.Status = "not_configured"
		base.Reason = "SERUM policy store unavailable (fail-closed)"
		return base
	}
	rec, err := e.Store.GetActivePolicy(ctx, companyID, resolvedEnv, surface, "")
	if err != nil || rec == nil {
		base.Status = "not_configured"
		base.Code = "SERUM_NOT_CONFIGURED"
		base.Reason = fmt.Sprintf("No active SERUM %s policy is published.", surface)
		return base
	}
	base.VersionID = rec.VersionID
	cfg := rec.Config
	if !getBool(cfg, false, "enabled") {
		base.Status = "disabled"
		base.Code = "SERUM_DISABLED"
		base.Reason = fmt.Sprintf("SERUM %s policy is published but disabled.", surface)
		return base
	}

	switch surface {
	case SurfaceLoops:
		maxSteps := getInt(cfg, 10, "maxSteps", "max_steps")
		requestedSteps := getInt(attrs, 1, "steps", "iteration")
		if requestedSteps > maxSteps {
			base.Status = "denied"
			base.Code = "SERUM_LOOP_STEP_LIMIT"
			base.Reason = fmt.Sprintf("Loop step %d exceeds SERUM maxSteps %d.", requestedSteps, maxSteps)
			return base
		}
		if getBool(cfg, true, "requireHumanGate", "require_human_gate") {
			if gateNeeded, _ := attrs["requiresGate"].(bool); gateNeeded {
				if approved, _ := attrs["approvalConfirmed"].(bool); !approved {
					base.Status = "denied"
					base.Code = "SERUM_LOOP_GATE_REQUIRED"
					base.Reason = "Loop phase requires human approval gate confirmation."
					return base
				}
			}
		}
	case SurfaceModelRouter:
		allowedProviders := getStringSlice(cfg, "allowedProviders", "allowed_providers")
		if len(allowedProviders) > 0 && subject != "" && !containsString(allowedProviders, subject) {
			base.Status = "denied"
			base.Code = "SERUM_PROVIDER_NOT_ALLOWED"
			base.Reason = fmt.Sprintf("Model provider %q is not allowlisted in SERUM model_router.", subject)
			return base
		}
	case SurfacePromptLibrary:
		allowedTemplates := getStringSlice(cfg, "allowedTemplates", "allowed_templates")
		if len(allowedTemplates) > 0 && subject != "" && !containsString(allowedTemplates, subject) {
			base.Status = "denied"
			base.Code = "SERUM_PROMPT_NOT_ALLOWED"
			base.Reason = fmt.Sprintf("Prompt template %q is not allowlisted.", subject)
			return base
		}
	case SurfaceEvalsQualityGates:
		minScore := getInt(cfg, 7000, "minScoreBps", "min_score_bps")
		if score, hasScore := attrs["scoreBps"]; hasScore {
			if asIntVal(score) < minScore {
				base.Status = "denied"
				base.Code = "SERUM_EVAL_BELOW_THRESHOLD"
				base.Reason = fmt.Sprintf("Eval score %d bps is below minimum threshold %d bps.", asIntVal(score), minScore)
				return base
			}
		}
	case SurfaceDustMCPGateway:
		allowedWorkspaces := getStringSlice(cfg, "allowedWorkspaceIds", "allowed_workspace_ids")
		if len(allowedWorkspaces) > 0 && subject != "" && !containsString(allowedWorkspaces, subject) {
			base.Status = "denied"
			base.Code = "SERUM_DUST_WORKSPACE_DENIED"
			base.Reason = fmt.Sprintf("Dust workspace %q is not allowlisted.", subject)
			return base
		}
	}

	base.Allowed = true
	base.Status = "allowed"
	base.Reason = fmt.Sprintf("SERUM %s policy allows execution.", surface)
	return base
}

// SeedDefaultDevPolicies populates permissive-but-safe dev/benchmark policies in an InMemoryPolicyStore.
func SeedDefaultDevPolicies(store *InMemoryPolicyStore, companyID int, env string) error {
	allTools := make([]any, 0, len(MCPToolScopes))
	for name := range MCPToolScopes {
		allTools = append(allTools, name)
	}
	policies := []PolicyRecord{
		{
			VersionID: 1, CompanyID: companyID, Environment: env, ConfigKey: SurfaceTools, PolicyName: "default",
			Config: map[string]any{
				"enabled":                    true,
				"registryMode":               "explicit_allowlist",
				"allowedTools":               allTools,
				"allowWriteTools":            true,
				"requireDryRunForWriteTools": false,
				"allowKamStagingTools":       true,
			},
		},
		{
			VersionID: 2, CompanyID: companyID, Environment: env, ConfigKey: SurfaceAgents, PolicyName: "default",
			Config: map[string]any{
				"enabled":               true,
				"humanApprovalRequired": true,
				"autonomy":              "propose_only",
				"allowedAgentIds":       []any{"rfp-compliance-fill", "rfp-section-draft", "bid-pilot", "kam-assistant"},
				"maxConcurrentRuns":     8,
			},
		},
		{
			VersionID: 3, CompanyID: companyID, Environment: env, ConfigKey: SurfaceLoops, PolicyName: "default",
			Config: map[string]any{"enabled": true, "maxSteps": 12, "requireHumanGate": true},
		},
		{
			VersionID: 4, CompanyID: companyID, Environment: env, ConfigKey: SurfaceModelRouter, PolicyName: "default",
			Config: map[string]any{"enabled": true, "allowedProviders": []any{"claude", "openai", "kimi", "nvidia_nim", "gemma", "dust"}},
		},
		{
			VersionID: 5, CompanyID: companyID, Environment: env, ConfigKey: SurfaceConnectors, PolicyName: "outbound_webhook",
			Config: map[string]any{
				"enabled":               true,
				"secretRefs":            []any{"vault://polo/webhooks"},
				"connectorMode":         "approved_write",
				"requireConnectionTest": false,
			},
		},
		{
			VersionID: 6, CompanyID: companyID, Environment: env, ConfigKey: SurfacePromptLibrary, PolicyName: "default",
			Config: map[string]any{"enabled": true},
		},
		{
			VersionID: 7, CompanyID: companyID, Environment: env, ConfigKey: SurfaceEvalsQualityGates, PolicyName: "default",
			Config: map[string]any{"enabled": true, "minScoreBps": 6000},
		},
		{
			VersionID: 8, CompanyID: companyID, Environment: env, ConfigKey: SurfaceDustMCPGateway, PolicyName: "default",
			Config: map[string]any{"enabled": true},
		},
		{
			VersionID: 9, CompanyID: companyID, Environment: env, ConfigKey: SurfaceRetrieval, PolicyName: "default",
			Config: map[string]any{"enabled": true},
		},
	}
	for _, p := range policies {
		if err := store.PutPolicy(p); err != nil {
			return err
		}
	}
	return nil
}

func isKnownSurface(s string) bool {
	for _, item := range AllSurfaces {
		if item == s {
			return true
		}
	}
	return false
}

func getBool(m map[string]any, def bool, keys ...string) bool {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			if b, ok := v.(bool); ok {
				return b
			}
		}
	}
	return def
}

func getString(m map[string]any, def string, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			if s, ok := v.(string); ok && s != "" {
				return s
			}
		}
	}
	return def
}

func getInt(m map[string]any, def int, keys ...string) int {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			return asIntVal(v)
		}
	}
	return def
}

func asIntVal(v any) int {
	switch tv := v.(type) {
	case int:
		return tv
	case int64:
		return int(tv)
	case float64:
		return int(tv)
	case json.Number:
		i, _ := tv.Int64()
		return int(i)
	default:
		return 0
	}
}

func containsInConfigList(m map[string]any, target string, keys ...string) bool {
	for _, k := range keys {
		raw, ok := m[k]
		if !ok || raw == nil {
			continue
		}
		switch tv := raw.(type) {
		case map[string]struct{}:
			_, exists := tv[target]
			return exists
		case []string:
			for _, s := range tv {
				if s == target {
					return true
				}
			}
			return false
		case []any:
			for _, item := range tv {
				if s, ok := item.(string); ok && s == target {
					return true
				}
			}
			return false
		}
	}
	return false
}

func getStringSlice(m map[string]any, keys ...string) []string {
	for _, k := range keys {
		raw, ok := m[k]
		if !ok || raw == nil {
			continue
		}
		switch tv := raw.(type) {
		case []string:
			return tv
		case []any:
			out := make([]string, 0, len(tv))
			for _, item := range tv {
				if s, ok := item.(string); ok {
					out = append(out, s)
				}
			}
			return out
		}
	}
	return nil
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

// ErrPolicyDenied wraps a SERUM Denial for callers expecting error semantics.
var ErrPolicyDenied = errors.New("SERUM runtime policy denied")
