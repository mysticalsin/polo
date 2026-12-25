package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	// MinSecretLength enforces a 256-bit minimum length (32 ASCII bytes / 64 hex chars recommended)
	// for critical production secrets, matching polo_core/controllers/internal_api.py.
	MinSecretLength = 32
)

var forbiddenWeakSecrets = map[string]struct{}{
	"change-me-in-production": {},
	"changeme":                {},
	"change-me":               {},
	"secret":                  {},
	"default":                 {},
	"development":             {},
	"polo-dev-secret":         {},
	"dev-secret":              {},
	"test-secret":             {},
	"insecure":                {},
	"password":                {},
	"placeholder":             {},
}

// Config holds all runtime settings for polo-gateway (API + 34-Tool MCP + Webhooks + Realtime).
type Config struct {
	Environment             string // development | test | staging | production
	APIListenAddr           string // default :4000
	MCPListenAddr           string // default :4001
	PublicBaseURL           string
	OdooURL                 string
	OdooDB                  string
	OdooLogin               string
	OdooAPIKey              string
	PoloEngineURL           string
	PoloAIURL               string
	RedisURL                string
	DatabaseURL             string
	PoloS2SSecret           string
	NPSTokenSecret          string
	AppSecret               string
	IntegrationTokenKey     string
	EmailTrackingSecret     string
	ClerkJWKSURL            string
	EntraJWKSURL            string
	EntraIssuer             string
	EntraAudience           string
	SSOAllowedEmailDomains  []string
	DemoMode                bool
	DemoSessionSecret       string
	DustWebhookSecret       string
	ClerkWebhookSecret      string
	SlackSigningSecret      string
	TwilioAuthToken         string
	ZoomWebhookSecret       string
	DocuSignWebhookSecret   string
	DocuSignAuthHost        string // configurable: account.docusign.com (prod) or account-d.docusign.com (demo)
	GraphClientState        string
	HubSpotClientSecret     string
	OpenAPIDocsEnabled      bool
	MetricsBearerToken      string
	AllowedOrigins          []string
	AllowedRedirectHosts    []string
	LegacyDoublePrefixAlias bool
	SerumEnvironment        string // dev | staging | production
	DeploymentMode          string // saas_pooled | saas_silo | onprem_airgapped
	RLSEnabled              bool
	RequireDualControl      bool
	AllowNonEuLLM           bool
	AirgapAllowedCIDRs      []string
	AirgapAllowedHosts      []string
	AICostCapDailyMicros    int64
	TrustProxyHeaders       bool
	TrustedProxyCIDRs       []string
	EnrichmentWorkerEnabled bool
	EnrichmentPollInterval  time.Duration
	HTTPReadTimeout         time.Duration
	HTTPWriteTimeout        time.Duration
	HTTPIdleTimeout         time.Duration
	ShutdownTimeout         time.Duration
}

// Load reads configuration from the process environment and enforces fail-closed
// production validation (SEC-02 remediation).
func Load() (*Config, error) {
	return LoadFromLookup(os.LookupEnv)
}

// LoadFromLookup loads configuration using an injectable env lookup function (ideal for tests).
func LoadFromLookup(lookup func(string) (string, bool)) (*Config, error) {
	get := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := lookup(k); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	getDefault := func(def string, keys ...string) string {
		if v := get(keys...); v != "" {
			return v
		}
		return def
	}
	getBool := func(def bool, keys ...string) bool {
		v := strings.ToLower(get(keys...))
		if v == "" {
			return def
		}
		b, err := strconv.ParseBool(v)
		if err != nil {
			return def
		}
		return b
	}

	env := strings.ToLower(getDefault("development", "POLO_ENV", "BIDSTACK_DEPLOY_ENV", "NODE_ENV"))

	apiAddr := get("API_LISTEN_ADDR")
	if apiAddr == "" {
		if port := get("API_PORT", "PORT"); port != "" {
			if strings.HasPrefix(port, ":") {
				apiAddr = port
			} else {
				apiAddr = ":" + port
			}
		} else {
			apiAddr = ":4000"
		}
	}

	mcpAddr := get("MCP_LISTEN_ADDR")
	if mcpAddr == "" {
		if port := get("MCP_PORT", "PORT_MCP"); port != "" {
			if strings.HasPrefix(port, ":") {
				mcpAddr = port
			} else {
				mcpAddr = ":" + port
			}
		} else {
			mcpAddr = ":4001"
		}
	}

	serumEnv := strings.ToLower(get("SERUM_CONFIG_ENVIRONMENT"))
	if serumEnv != "dev" && serumEnv != "staging" && serumEnv != "production" {
		switch env {
		case "production":
			serumEnv = "production"
		case "staging":
			serumEnv = "staging"
		default:
			serumEnv = "dev"
		}
	}

	docusignHost := get("DOCUSIGN_AUTH_HOST")
	if docusignHost == "" {
		if env == "production" {
			docusignHost = "account.docusign.com"
		} else {
			docusignHost = "account-d.docusign.com"
		}
	}

	deployMode := strings.ToLower(getDefault("saas_pooled", "POLO_DEPLOYMENT_MODE"))
	if deployMode != "saas_pooled" && deployMode != "saas_silo" && deployMode != "onprem_airgapped" {
		deployMode = "saas_pooled"
	}
	var aiCostCap int64
	if rawCap := get("POLO_AI_COST_CAP_DAILY_MICROS"); rawCap != "" {
		if parsed, err := strconv.ParseInt(rawCap, 10, 64); err == nil && parsed >= 0 {
			aiCostCap = parsed
		}
	}
	airgapCIDRs := splitCSV(get("POLO_AIRGAP_ALLOWED_CIDRS"))
	if len(airgapCIDRs) == 0 && deployMode == "onprem_airgapped" {
		airgapCIDRs = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
	}
	airgapHosts := splitCSV(get("POLO_AIRGAP_ALLOWED_HOSTS"))
	if len(airgapHosts) == 0 && deployMode == "onprem_airgapped" {
		airgapHosts = []string{"ollama", "vllm", "hindsight", "odoo", "polo-engine", "polo-ai", "polo-gateway"}
	}

	enrichmentPoll := 15 * time.Second
	if rawPoll := get("POLO_ENRICHMENT_POLL_INTERVAL_SEC"); rawPoll != "" {
		if sec, err := strconv.Atoi(rawPoll); err == nil && sec >= 1 && sec <= 3600 {
			enrichmentPoll = time.Duration(sec) * time.Second
		}
	}

	cfg := &Config{
		Environment:             env,
		APIListenAddr:           apiAddr,
		MCPListenAddr:           mcpAddr,
		PublicBaseURL:           getDefault("http://localhost:4000", "PUBLIC_BASE_URL"),
		OdooURL:                 strings.TrimRight(getDefault("http://localhost:8069", "ODOO_URL"), "/"),
		OdooDB:                  getDefault("polo_odoo", "ODOO_DB", "POSTGRES_DB"),
		OdooLogin:               getDefault("svc_polo_gateway", "ODOO_LOGIN"),
		OdooAPIKey:              get("ODOO_API_KEY"),
		PoloEngineURL:           strings.TrimRight(getDefault("http://localhost:8090", "POLO_ENGINE_URL"), "/"),
		PoloAIURL:               strings.TrimRight(getDefault("http://localhost:8000", "POLO_AI_URL"), "/"),
		RedisURL:                get("REDIS_URL"),
		DatabaseURL:             get("DATABASE_URL"),
		PoloS2SSecret:           get("POLO_S2S_SECRET"),
		NPSTokenSecret:          get("NPS_TOKEN_SECRET"),
		AppSecret:               get("APP_SECRET"),
		IntegrationTokenKey:     get("INTEGRATION_TOKEN_KEY"),
		EmailTrackingSecret:     get("EMAIL_TRACKING_SECRET"),
		ClerkJWKSURL:            get("CLERK_JWKS_URL"),
		EntraJWKSURL:            get("ENTRA_JWKS_URL"),
		EntraIssuer:             get("ENTRA_ISSUER"),
		EntraAudience:           get("ENTRA_AUDIENCE"),
		SSOAllowedEmailDomains:  splitCSV(get("SSO_ALLOWED_EMAIL_DOMAINS")),
		DemoMode:                getBool(false, "DEMO_MODE"),
		DemoSessionSecret:       get("DEMO_SESSION_SECRET"),
		DustWebhookSecret:       get("DUST_WEBHOOK_SECRET"),
		ClerkWebhookSecret:      get("CLERK_WEBHOOK_SECRET"),
		SlackSigningSecret:      get("SLACK_SIGNING_SECRET"),
		TwilioAuthToken:         get("TWILIO_AUTH_TOKEN"),
		ZoomWebhookSecret:       get("ZOOM_WEBHOOK_SECRET"),
		DocuSignWebhookSecret:   get("DOCUSIGN_WEBHOOK_SECRET"),
		DocuSignAuthHost:        docusignHost,
		GraphClientState:        get("MS_GRAPH_CLIENT_STATE", "GRAPH_CLIENT_STATE"),
		HubSpotClientSecret:     get("HUBSPOT_CLIENT_SECRET", "HUBSPOT_WEBHOOK_SECRET"),
		OpenAPIDocsEnabled:      getBool(env != "production", "OPENAPI_DOCS_ENABLED"),
		MetricsBearerToken:      get("METRICS_BEARER_TOKEN"),
		AllowedOrigins:          splitCSV(get("CORS_ALLOWED_ORIGINS")),
		AllowedRedirectHosts:    splitCSV(get("ALLOWED_REDIRECT_HOSTS")),
		LegacyDoublePrefixAlias: getBool(false, "POLO_LEGACY_DOUBLE_PREFIX_ALIAS"),
		SerumEnvironment:        serumEnv,
		DeploymentMode:          deployMode,
		RLSEnabled:              getBool(env == "production", "POLO_RLS_ENABLED"),
		RequireDualControl:      getBool(deployMode == "onprem_airgapped" || deployMode == "saas_silo", "POLO_REQUIRE_DUAL_CONTROL"),
		AllowNonEuLLM:           getBool(false, "POLO_ALLOW_NON_EU_LLM"),
		AirgapAllowedCIDRs:      airgapCIDRs,
		AirgapAllowedHosts:      airgapHosts,
		AICostCapDailyMicros:    aiCostCap,
		TrustProxyHeaders:       getBool(false, "POLO_TRUST_PROXY_HEADERS", "TRUST_PROXY_HEADERS"),
		TrustedProxyCIDRs:       splitCSV(get("POLO_TRUSTED_PROXY_CIDRS", "TRUSTED_PROXY_CIDRS")),
		EnrichmentWorkerEnabled: getBool(true, "POLO_ENRICHMENT_WORKER_ENABLED"),
		EnrichmentPollInterval:  enrichmentPoll,
		HTTPReadTimeout:         30 * time.Second,
		HTTPWriteTimeout:        120 * time.Second,
		HTTPIdleTimeout:         90 * time.Second,
		ShutdownTimeout:         15 * time.Second,
	}

	// Derive non-production dev defaults ONLY in non-production environments; never in production/staging!
	if !cfg.IsProduction() {
		if cfg.EmailTrackingSecret == "" && cfg.AppSecret != "" {
			cfg.EmailTrackingSecret = cfg.AppSecret
		}
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// IsProduction returns true for production and staging runtimes (fail-closed).
func (c *Config) IsProduction() bool {
	return c.Environment == "production" || c.Environment == "staging"
}

// IsAirgapped returns true when POLO_DEPLOYMENT_MODE=onprem_airgapped.
func (c *Config) IsAirgapped() bool {
	return strings.EqualFold(strings.TrimSpace(c.DeploymentMode), "onprem_airgapped")
}

// IsInsecureSecret detects missing, short, weak default, or all-zero / single-character secrets (SEC-02).
func IsInsecureSecret(val string) bool {
	cleaned := strings.TrimSpace(val)
	if len(cleaned) < MinSecretLength {
		return true
	}
	lower := strings.ToLower(cleaned)
	if _, bad := forbiddenWeakSecrets[lower]; bad {
		return true
	}
	if strings.Contains(lower, "change-me-in-production") || strings.Contains(lower, "changeme") {
		return true
	}
	// Reject all-zero hex ('0'.repeat(64)) or any uniform single-character string.
	first := cleaned[0]
	allSame := true
	for i := 1; i < len(cleaned); i++ {
		if cleaned[i] != first {
			allSame = false
			break
		}
	}
	return allSame
}

// Validate enforces fail-closed security invariants before the service boots.
func (c *Config) Validate() error {
	var errs []string

	if c.IsProduction() {
		if IsInsecureSecret(c.PoloS2SSecret) {
			errs = append(errs, "POLO_S2S_SECRET must be set to a high-entropy secret (>=32 chars, non-zero, non-default) in production")
		}
		if IsInsecureSecret(c.NPSTokenSecret) {
			errs = append(errs, "NPS_TOKEN_SECRET must be set to a high-entropy secret (>=32 chars, non-zero, non-default) in production")
		}
		if strings.TrimSpace(c.RedisURL) == "" {
			errs = append(errs, "REDIS_URL is mandatory in production (fail-closed rate limiting, dedup, and locks)")
		} else if u, err := url.Parse(c.RedisURL); err != nil || (u.Scheme != "redis" && u.Scheme != "rediss") || u.Host == "" {
			errs = append(errs, fmt.Sprintf("REDIS_URL is invalid: %q", c.RedisURL))
		}
		if IsInsecureSecret(c.AppSecret) {
			errs = append(errs, "APP_SECRET must be set to a high-entropy secret (>=32 chars, non-zero, non-default) in production")
		}
		if IsInsecureSecret(c.EmailTrackingSecret) {
			errs = append(errs, "EMAIL_TRACKING_SECRET must be set to a high-entropy secret (>=32 chars, non-zero, non-default) in production")
		}
		if c.DemoMode {
			if c.ClerkJWKSURL != "" {
				errs = append(errs, "DEMO_MODE cannot be enabled alongside CLERK_JWKS_URL in production")
			}
			if IsInsecureSecret(c.DemoSessionSecret) {
				errs = append(errs, "DEMO_SESSION_SECRET must be a high-entropy secret when DEMO_MODE=true in production")
			}
		}
	} else {
		// Even outside production, explicitly reject obvious known-bad placeholder values if explicitly set
		if c.PoloS2SSecret != "" && isExplicitWeakPlaceholder(c.PoloS2SSecret) {
			errs = append(errs, "POLO_S2S_SECRET cannot be an all-zero or forbidden placeholder secret")
		}
		if c.NPSTokenSecret != "" && isExplicitWeakPlaceholder(c.NPSTokenSecret) {
			errs = append(errs, "NPS_TOKEN_SECRET cannot be an all-zero or forbidden placeholder secret")
		}
	}

	if len(errs) > 0 {
		return errors.New("configuration validation failed (fail-closed): " + strings.Join(errs, "; "))
	}
	return nil
}

func isExplicitWeakPlaceholder(val string) bool {
	cleaned := strings.TrimSpace(val)
	if cleaned == "" {
		return false
	}
	lower := strings.ToLower(cleaned)
	if _, bad := forbiddenWeakSecrets[lower]; bad {
		return true
	}
	if strings.Contains(lower, "change-me-in-production") {
		return true
	}
	allZero := true
	for i := 0; i < len(cleaned); i++ {
		if cleaned[i] != '0' {
			allZero = false
			break
		}
	}
	return allZero && len(cleaned) >= 8
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
