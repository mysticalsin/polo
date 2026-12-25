package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/redis/go-redis/v9"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/config"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/odoo"
)

// CanonicalPermissions mirrors polo_core/models/polo_rbac.py (exact 53 active permissions:
// 27 :read and 26 :write; audit-log is read-only).
var CanonicalPermissions = []string{
	"accounts:read",
	"accounts:write",
	"activities:read",
	"activities:write",
	"agents:read",
	"agents:write",
	"audit-log:read",
	"bid-scores:read",
	"bid-scores:write",
	"comments:read",
	"comments:write",
	"companies:read",
	"companies:write",
	"contacts:read",
	"contacts:write",
	"customFields:read",
	"customFields:write",
	"customObjects:read",
	"customObjects:write",
	"documents:read",
	"documents:write",
	"files:read",
	"files:write",
	"integrations:read",
	"integrations:write",
	"kam:read",
	"kam:write",
	"leads:read",
	"leads:write",
	"mcp:read",
	"mcp:write",
	"opportunities:read",
	"opportunities:write",
	"proposals:read",
	"proposals:write",
	"reports:read",
	"reports:write",
	"service-desk:read",
	"service-desk:write",
	"settings:read",
	"settings:write",
	"tags:read",
	"tags:write",
	"tasks:read",
	"tasks:write",
	"territories:read",
	"territories:write",
	"users:read",
	"users:write",
	"webhooks:read",
	"webhooks:write",
	"workflows:read",
	"workflows:write",
}

// CanonicalPermissionSet provides O(1) validation over the 53 canonical permissions.
var CanonicalPermissionSet map[string]bool

// MCPBaseScopes explicitly includes 'kam' alongside 'mcp', 'read', 'write' (SEC-01 fix).
var MCPBaseScopes = map[string]bool{
	"mcp":   true,
	"read":  true,
	"write": true,
	"kam":   true,
}

// MCPScopeRequiredPermissions defines the backing permission a human Admin must hold
// to mint each base MCP scope (subset privilege check).
var MCPScopeRequiredPermissions = map[string]string{
	"mcp":   "mcp:read",
	"read":  "mcp:read",
	"write": "mcp:write",
	"kam":   "kam:write",
}

// LegacyRoleAliasMap eliminates the legacy 'Read-only' vs 'Read-Only' collision (SEC-06).
var LegacyRoleAliasMap = map[string]string{
	"read-only":           "Read-Only",
	"readonly":            "Read-Only",
	"read_only":           "Read-Only",
	"viewer":              "Read-Only",
	"member":              "Read-Only",
	"admin":               "Admin",
	"sales manager":       "Sales Manager",
	"account executive":   "Account Executive",
	"sdr":                 "SDR",
	"customer success":    "Customer Success",
	"sales":               "Sales",
	"presales":            "Presales",
	"finance":             "Finance",
	"manager":             "Manager",
	"executive":           "Executive",
	"service desk":        "Service Desk",
	"external partner":       "External Partner",
	"key account manager":    "Key Account Manager",
	"kam":                    "Key Account Manager",
	"global account manager": "Global Account Manager",
	"gam":                    "Global Account Manager",
}

// CanonicalRolePermissions defines the default permission matrix for the 15 canonical roles.
// Read-Only strictly NEVER holds audit-log:read or any :write permission (SEC-06).
var CanonicalRolePermissions map[string][]string

func init() {
	CanonicalPermissionSet = make(map[string]bool, len(CanonicalPermissions))
	allReadNoAudit := make([]string, 0, 26)
	for _, p := range CanonicalPermissions {
		CanonicalPermissionSet[p] = true
		if strings.HasSuffix(p, ":read") && p != "audit-log:read" {
			allReadNoAudit = append(allReadNoAudit, p)
		}
	}

	CanonicalRolePermissions = map[string][]string{
		"Admin": append([]string(nil), CanonicalPermissions...),
		"Read-Only": append([]string(nil), allReadNoAudit...),
		"Sales Manager": {
			"accounts:read", "accounts:write", "activities:read", "activities:write",
			"bid-scores:read", "bid-scores:write", "comments:read", "comments:write",
			"companies:read", "companies:write", "contacts:read", "contacts:write",
			"documents:read", "documents:write", "files:read", "files:write",
			"kam:read", "kam:write", "leads:read", "leads:write",
			"opportunities:read", "opportunities:write", "proposals:read", "proposals:write",
			"reports:read", "reports:write", "tags:read", "tags:write",
			"tasks:read", "tasks:write", "territories:read", "territories:write",
			"users:read",
		},
		"Account Executive": {
			"accounts:read", "accounts:write", "activities:read", "activities:write",
			"bid-scores:read", "bid-scores:write", "comments:read", "comments:write",
			"companies:read", "companies:write", "contacts:read", "contacts:write",
			"documents:read", "documents:write", "files:read", "files:write",
			"leads:read", "leads:write", "opportunities:read", "opportunities:write",
			"proposals:read", "proposals:write", "reports:read", "tags:read", "tasks:read", "tasks:write",
		},
		"SDR": {
			"accounts:read", "activities:read", "activities:write", "comments:read", "comments:write",
			"companies:read", "companies:write", "contacts:read", "contacts:write",
			"leads:read", "leads:write", "opportunities:read", "tags:read", "tasks:read", "tasks:write",
		},
		"Customer Success": {
			"accounts:read", "accounts:write", "activities:read", "activities:write",
			"comments:read", "comments:write", "companies:read", "contacts:read", "contacts:write",
			"documents:read", "opportunities:read", "reports:read",
			"service-desk:read", "service-desk:write", "tasks:read", "tasks:write",
		},
		"Sales": {
			"accounts:read", "activities:read", "activities:write", "comments:read", "comments:write",
			"companies:read", "contacts:read", "contacts:write", "leads:read", "leads:write",
			"opportunities:read", "opportunities:write", "proposals:read", "tasks:read", "tasks:write",
		},
		"Presales": {
			"accounts:read", "activities:read", "activities:write", "agents:read",
			"bid-scores:read", "bid-scores:write", "comments:read", "comments:write",
			"companies:read", "contacts:read", "documents:read", "documents:write",
			"files:read", "files:write", "opportunities:read", "opportunities:write",
			"proposals:read", "proposals:write", "reports:read", "tags:read", "tasks:read", "tasks:write",
		},
		"Finance": {
			"accounts:read", "companies:read", "documents:read", "opportunities:read",
			"proposals:read", "reports:read", "reports:write",
		},
		"Manager": {
			"accounts:read", "accounts:write", "activities:read", "activities:write",
			"bid-scores:read", "bid-scores:write", "comments:read", "comments:write",
			"companies:read", "companies:write", "contacts:read", "contacts:write",
			"documents:read", "documents:write", "kam:read", "kam:write",
			"leads:read", "leads:write", "opportunities:read", "opportunities:write",
			"proposals:read", "proposals:write", "reports:read", "reports:write",
			"tasks:read", "tasks:write", "territories:read", "users:read",
		},
		"Executive": append([]string{"audit-log:read"}, allReadNoAudit...),
		"Service Desk": {
			"accounts:read", "activities:read", "activities:write", "comments:read", "comments:write",
			"companies:read", "contacts:read", "service-desk:read", "service-desk:write",
			"tasks:read", "tasks:write",
		},
		"External Partner": {
			"comments:read", "comments:write", "documents:read", "opportunities:read", "proposals:read", "tasks:read",
		},
		"Key Account Manager": {
			"accounts:read", "accounts:write", "activities:read", "activities:write",
			"bid-scores:read", "comments:read", "comments:write", "companies:read", "companies:write",
			"contacts:read", "contacts:write", "documents:read", "documents:write",
			"files:read", "files:write", "kam:read", "kam:write",
			"leads:read", "leads:write", "opportunities:read", "opportunities:write",
			"proposals:read", "proposals:write", "reports:read", "tags:read", "tasks:read", "tasks:write",
		},
		"Global Account Manager": {
			"accounts:read", "accounts:write", "activities:read", "activities:write",
			"agents:read", "bid-scores:read", "bid-scores:write",
			"comments:read", "comments:write", "companies:read", "companies:write",
			"contacts:read", "contacts:write", "documents:read", "documents:write",
			"files:read", "files:write", "kam:read", "kam:write",
			"leads:read", "leads:write", "opportunities:read", "opportunities:write",
			"proposals:read", "proposals:write", "reports:read", "reports:write",
			"tags:read", "tags:write", "tasks:read", "tasks:write", "territories:read", "users:read",
		},
	}
}

// NormalizeRoleName maps case-colliding or legacy role spellings (e.g. "Read-only") to their canonical name.
func NormalizeRoleName(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if canonical, ok := LegacyRoleAliasMap[strings.ToLower(trimmed)]; ok {
		return canonical
	}
	return trimmed
}

// IsValidAPIScope returns true if scope is one of the 4 MCP base scopes (incl. 'kam'),
// the 'scim' provisioning scope, or one of the 53 canonical permissions.
func IsValidAPIScope(scope string) bool {
	return MCPBaseScopes[scope] || CanonicalPermissionSet[scope] || scope == "scim"
}

// Actor represents the verified caller attached to every authenticated HTTP/MCP/WS request context.
type Actor struct {
	UserID           string          `json:"userId"`
	UserUUID         string          `json:"userUuid"`
	OdooUID          int             `json:"odooUid"`
	Email            string          `json:"email"`
	Name             string          `json:"name"`
	AvatarURL        string          `json:"avatarUrl,omitempty"`
	CompanyID        int             `json:"companyId"`
	CompanyUUID      string          `json:"companyUuid"`
	Roles            []string        `json:"roles"`
	Permissions      map[string]bool `json:"permissions"`
	IsAdmin          bool            `json:"isAdmin"`
	IsAPIKey         bool            `json:"isApiKey"`
	APIKeyID         string          `json:"apiKeyId,omitempty"`
	APIKeyHash       string          `json:"apiKeyHash,omitempty"`
	APIKeyScopes     map[string]bool `json:"apiKeyScopes,omitempty"`
	AuthMethod       string          `json:"authMethod"` // api_key | clerk_jwt | entra_oidc | demo | dev_stub
	MFAVerified      bool            `json:"mfaVerified"`
	AuthMethods      []string        `json:"authMethods,omitempty"`
	OIDCGroups       []string        `json:"oidcGroups,omitempty"`
	AllowedCountries []string        `json:"allowedCountries"` // nil means unrestricted (scope_all=true)
}

// HasPermission checks if the actor holds a canonical permission.
func (a *Actor) HasPermission(perm string) bool {
	if a == nil {
		return false
	}
	if a.IsAPIKey {
		return a.APIKeyScopes[perm] || a.Permissions[perm]
	}
	if a.IsAdmin && CanonicalPermissionSet[perm] {
		return true
	}
	return a.Permissions[perm]
}

// HasRole checks canonicalized role membership (e.g. "admin" == "Admin", "Read-only" == "Read-Only").
func (a *Actor) HasRole(role string) bool {
	if a == nil {
		return false
	}
	want := NormalizeRoleName(role)
	if want == "Admin" && a.IsAdmin {
		return true
	}
	for _, r := range a.Roles {
		if NormalizeRoleName(r) == want {
			return true
		}
	}
	return false
}

// HasMCPScope checks non-hierarchical MCP tool scope ('read', 'write', 'kam') plus 'mcp'.
func (a *Actor) HasMCPScope(scope string) bool {
	if a == nil {
		return false
	}
	if a.IsAPIKey {
		if !a.APIKeyScopes["mcp"] {
			return false
		}
		return a.APIKeyScopes[scope]
	}
	// Human users calling MCP directly map from RBAC permissions.
	reqPerm, ok := MCPScopeRequiredPermissions[scope]
	if !ok {
		return false
	}
	return a.HasPermission("mcp:read") && a.HasPermission(reqPerm)
}

// CanAccessCountry enforces UserGroup country scoping (nil AllowedCountries == all countries).
func (a *Actor) CanAccessCountry(countryCode string) bool {
	if a == nil {
		return false
	}
	if a.AllowedCountries == nil {
		return true
	}
	target := strings.ToUpper(strings.TrimSpace(countryCode))
	if target == "" {
		return false
	}
	for _, c := range a.AllowedCountries {
		if strings.EqualFold(strings.TrimSpace(c), target) {
			return true
		}
	}
	return false
}

type actorContextKey struct{}

// WithActor attaches an authenticated Actor to context.
func WithActor(ctx context.Context, actor *Actor) context.Context {
	return context.WithValue(ctx, actorContextKey{}, actor)
}

// FromContext retrieves the authenticated Actor from context.
func FromContext(ctx context.Context) (*Actor, bool) {
	a, ok := ctx.Value(actorContextKey{}).(*Actor)
	return a, ok && a != nil
}

// HashAPIKey computes the SHA-256 hex digest of an API key (matching polo_api_key.py).
func HashAPIKey(rawKey string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(rawKey)))
	return hex.EncodeToString(sum[:])
}

// APIKeyInfo is returned by APIKeyVerifier implementations (Odoo S2S or test/in-memory verifier).
type APIKeyInfo struct {
	ID               string   `json:"id"`
	LegacyUUID       string   `json:"legacy_uuid"`
	Name             string   `json:"name"`
	KeyPrefix        string   `json:"key_prefix"`
	CompanyID        int      `json:"company_id"`
	CompanyUUID      string   `json:"company_uuid"`
	Scopes           []string `json:"scopes"`
	AllowedCountries []string `json:"allowed_countries,omitempty"`
	Active           bool     `json:"active"`
	Revoked          bool     `json:"revoked"`
	ExpiresAt        *time.Time
}

// APIKeyVerifier resolves a raw API key to verified key metadata.
type APIKeyVerifier interface {
	VerifyAPIKey(ctx context.Context, rawKey string) (*APIKeyInfo, error)
}

// IdentityResolver resolves a JWT subject/email into an Odoo Actor (roles, permissions, countries).
type IdentityResolver interface {
	ResolveUser(ctx context.Context, clerkUserID, email string, companyID int) (*Actor, error)
}

// StaticAPIKeyStore is an in-memory API key store (ideal for tests, benchmarks, and dev seeding).
type StaticAPIKeyStore struct {
	mu     sync.RWMutex
	byHash map[string]*APIKeyInfo
}

func NewStaticAPIKeyStore() *StaticAPIKeyStore {
	return &StaticAPIKeyStore{byHash: make(map[string]*APIKeyInfo)}
}

func (s *StaticAPIKeyStore) Register(rawKey string, info APIKeyInfo) string {
	h := HashAPIKey(rawKey)
	cp := info
	cp.Active = true
	s.mu.Lock()
	s.byHash[h] = &cp
	s.mu.Unlock()
	return h
}

func (s *StaticAPIKeyStore) Revoke(rawKey string) {
	h := HashAPIKey(rawKey)
	s.mu.Lock()
	if info, ok := s.byHash[h]; ok {
		info.Revoked = true
	}
	s.mu.Unlock()
}

func (s *StaticAPIKeyStore) VerifyAPIKey(_ context.Context, rawKey string) (*APIKeyInfo, error) {
	h := HashAPIKey(rawKey)
	s.mu.RLock()
	info, ok := s.byHash[h]
	s.mu.RUnlock()
	if !ok || info == nil || !info.Active || info.Revoked {
		return nil, errors.New("invalid or revoked API key")
	}
	if info.ExpiresAt != nil && time.Now().After(*info.ExpiresAt) {
		return nil, errors.New("API key expired")
	}
	return info, nil
}

// OdooAPIKeyVerifier verifies X-API-Key against Redis cache + Odoo S2S /polo/internal/v1/api-keys/verify.
type OdooAPIKeyVerifier struct {
	Odoo     odoo.Client
	Redis    *redis.Client
	CacheTTL time.Duration
	Fallback APIKeyVerifier
}

func (v *OdooAPIKeyVerifier) VerifyAPIKey(ctx context.Context, rawKey string) (*APIKeyInfo, error) {
	trimmed := strings.TrimSpace(rawKey)
	if trimmed == "" {
		return nil, errors.New("empty API key")
	}
	keyHash := HashAPIKey(trimmed)
	cacheKey := "polo:apikey:" + keyHash

	if v.Redis != nil {
		if cached, err := v.Redis.Get(ctx, cacheKey).Bytes(); err == nil && len(cached) > 0 {
			var info APIKeyInfo
			if json.Unmarshal(cached, &info) == nil && info.Active && !info.Revoked {
				if info.ExpiresAt == nil || time.Now().Before(*info.ExpiresAt) {
					return &info, nil
				}
			}
		}
	}

	if v.Fallback != nil {
		if info, err := v.Fallback.VerifyAPIKey(ctx, trimmed); err == nil && info != nil {
			return info, nil
		}
	}

	if v.Odoo == nil {
		return nil, errors.New("no API key verifier backend available")
	}

	var resp struct {
		Valid            bool     `json:"valid"`
		ID               any      `json:"id"`
		LegacyUUID       string   `json:"legacy_uuid"`
		Name             string   `json:"name"`
		KeyPrefix        string   `json:"key_prefix"`
		CompanyID        int      `json:"company_id"`
		CompanyUUID      string   `json:"company_uuid"`
		Scopes           []string `json:"scopes"`
		AllowedCountries []string `json:"allowed_countries"`
		ExpiresAt        *string  `json:"expires_at"`
	}
	status, err := v.Odoo.CallS2S(ctx, http.MethodPost, "/polo/internal/v1/api-keys/verify", 0, map[string]any{
		"api_key": trimmed,
	}, &resp)
	if err != nil || status != http.StatusOK || !resp.Valid {
		return nil, errors.New("invalid API key")
	}

	info := &APIKeyInfo{
		ID:               fmt.Sprint(resp.ID),
		LegacyUUID:       resp.LegacyUUID,
		Name:             resp.Name,
		KeyPrefix:        resp.KeyPrefix,
		CompanyID:        resp.CompanyID,
		CompanyUUID:      resp.CompanyUUID,
		Scopes:           resp.Scopes,
		AllowedCountries: resp.AllowedCountries,
		Active:           true,
	}
	if resp.ExpiresAt != nil && *resp.ExpiresAt != "" {
		for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05.999999", "2006-01-02T15:04:05", "2006-01-02 15:04:05"} {
			if t, err := time.Parse(layout, *resp.ExpiresAt); err == nil {
				utc := t.UTC()
				info.ExpiresAt = &utc
				break
			}
		}
	}

	if v.Redis != nil {
		ttl := v.CacheTTL
		if ttl <= 0 {
			ttl = 30 * time.Second
		}
		if raw, err := json.Marshal(info); err == nil {
			_ = v.Redis.Set(ctx, cacheKey, raw, ttl).Err()
		}
	}
	return info, nil
}

// OdooIdentityResolver resolves JWT users against Odoo S2S /polo/internal/v1/whoami
// with L1 in-process TTL cache (5s) + L2 tenant-prefixed Redis cache (60s) so every
// JWT HTTP request does not hammer Odoo with 5-6 SQL queries.
type OdooIdentityResolver struct {
	Odoo  odoo.Client
	Redis *redis.Client

	mu      sync.RWMutex
	l1Cache map[string]cachedIdentity
}

type cachedIdentity struct {
	actor     *Actor
	expiresAt time.Time
}

func (r *OdooIdentityResolver) Invalidate(ctx context.Context, companyID int) {
	prefix := fmt.Sprintf("tenant:%d:whoami:", companyID)
	r.mu.Lock()
	for k := range r.l1Cache {
		if strings.HasPrefix(k, prefix) {
			delete(r.l1Cache, k)
		}
	}
	r.mu.Unlock()
	if r.Redis != nil {
		iter := r.Redis.Scan(ctx, 0, prefix+"*", 200).Iterator()
		for iter.Next(ctx) {
			_ = r.Redis.Del(ctx, iter.Val()).Err()
		}
	}
}

func (r *OdooIdentityResolver) ResolveUser(ctx context.Context, clerkUserID, email string, companyID int) (*Actor, error) {
	if r.Odoo == nil {
		return nil, errors.New("odoo client unavailable")
	}
	rawKey := strings.ToLower(strings.TrimSpace(clerkUserID)) + "|" + strings.ToLower(strings.TrimSpace(email))
	sum := sha256.Sum256([]byte(rawKey))
	cacheKey := fmt.Sprintf("tenant:%d:whoami:%s", companyID, hex.EncodeToString(sum[:16]))

	r.mu.RLock()
	if r.l1Cache != nil {
		if entry, ok := r.l1Cache[cacheKey]; ok && time.Now().Before(entry.expiresAt) && entry.actor != nil {
			cp := *entry.actor
			r.mu.RUnlock()
			return &cp, nil
		}
	}
	r.mu.RUnlock()

	if r.Redis != nil {
		if raw, err := r.Redis.Get(ctx, cacheKey).Bytes(); err == nil && len(raw) > 0 {
			var cached Actor
			if json.Unmarshal(raw, &cached) == nil && cached.CompanyID > 0 {
				r.putL1(cacheKey, &cached)
				return &cached, nil
			}
		}
	}

	payload := map[string]any{}
	if clerkUserID != "" {
		payload["actor_clerk_user_id"] = clerkUserID
	}
	if email != "" {
		payload["login"] = email
	}
	if companyID > 0 {
		payload["company_id"] = companyID
	}

	var out struct {
		UserID           int      `json:"user_id"`
		LegacyUUID       string   `json:"legacy_uuid"`
		ClerkUserID      string   `json:"clerk_user_id"`
		Login            string   `json:"login"`
		Name             string   `json:"name"`
		CompanyID        int      `json:"company_id"`
		CompanyUUID      string   `json:"company_uuid"`
		Roles            []string `json:"roles"`
		Permissions      []string `json:"permissions"`
		IsAdmin          bool     `json:"is_admin"`
		AllowedCountries []string `json:"allowed_countries"`
	}
	status, err := r.Odoo.CallS2S(ctx, http.MethodPost, "/polo/internal/v1/whoami", companyID, payload, &out)
	if err != nil || status != http.StatusOK {
		return nil, errors.New("failed to resolve user identity in Odoo")
	}

	perms := make(map[string]bool, len(out.Permissions))
	for _, p := range out.Permissions {
		perms[p] = true
	}
	roles := make([]string, 0, len(out.Roles))
	for _, rl := range out.Roles {
		roles = append(roles, NormalizeRoleName(rl))
	}
	actor := &Actor{
		UserID:           strconv.Itoa(out.UserID),
		UserUUID:         out.LegacyUUID,
		OdooUID:          out.UserID,
		Email:            out.Login,
		Name:             out.Name,
		CompanyID:        out.CompanyID,
		CompanyUUID:      out.CompanyUUID,
		Roles:            roles,
		Permissions:      perms,
		IsAdmin:          out.IsAdmin,
		AllowedCountries: out.AllowedCountries,
	}
	r.putL1(cacheKey, actor)
	if r.Redis != nil {
		if raw, err := json.Marshal(actor); err == nil {
			_ = r.Redis.Set(ctx, cacheKey, raw, 60*time.Second).Err()
		}
	}
	return actor, nil
}

func (r *OdooIdentityResolver) putL1(key string, actor *Actor) {
	r.mu.Lock()
	if r.l1Cache == nil {
		r.l1Cache = make(map[string]cachedIdentity, 128)
	}
	if len(r.l1Cache) > 10000 {
		// Bounded eviction to prevent unbounded memory growth
		r.l1Cache = make(map[string]cachedIdentity, 128)
	}
	cp := *actor
	r.l1Cache[key] = cachedIdentity{actor: &cp, expiresAt: time.Now().Add(5 * time.Second)}
	r.mu.Unlock()
}

// JWKSKeySet caches public keys fetched from Clerk or Microsoft Entra ID JWKS endpoints.
type JWKSKeySet struct {
	mu       sync.RWMutex
	keys     map[string]any // kid -> *rsa.PublicKey | *ecdsa.PublicKey
	fetched  time.Time
	cacheTTL time.Duration
	client   *http.Client
}

func NewJWKSKeySet() *JWKSKeySet {
	return &JWKSKeySet{
		keys:     make(map[string]any),
		cacheTTL: 5 * time.Minute,
		client:   &http.Client{Timeout: 8 * time.Second},
	}
}

// AddStaticKey registers a public key directly (useful for unit tests and pinned keys).
func (j *JWKSKeySet) AddStaticKey(kid string, pub any) {
	j.mu.Lock()
	j.keys[kid] = pub
	j.fetched = time.Now().Add(24 * time.Hour)
	j.mu.Unlock()
}

func (j *JWKSKeySet) Lookup(ctx context.Context, jwksURL, kid string) (any, error) {
	j.mu.RLock()
	if pub, ok := j.keys[kid]; ok && time.Since(j.fetched) < j.cacheTTL {
		j.mu.RUnlock()
		return pub, nil
	}
	j.mu.RUnlock()

	if jwksURL == "" {
		return nil, errors.New("JWKS URL not configured")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := j.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	var doc struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			N   string `json:"n"`
			E   string `json:"e"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}

	parsed := make(map[string]any, len(doc.Keys))
	for _, k := range doc.Keys {
		switch k.Kty {
		case "RSA":
			nb, err1 := base64.RawURLEncoding.DecodeString(k.N)
			eb, err2 := base64.RawURLEncoding.DecodeString(k.E)
			if err1 == nil && err2 == nil {
				eInt := int(new(big.Int).SetBytes(eb).Int64())
				parsed[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: eInt}
			}
		case "EC":
			xb, err1 := base64.RawURLEncoding.DecodeString(k.X)
			yb, err2 := base64.RawURLEncoding.DecodeString(k.Y)
			if err1 == nil && err2 == nil {
				var curve elliptic.Curve
				switch k.Crv {
				case "P-256":
					curve = elliptic.P256()
				case "P-384":
					curve = elliptic.P384()
				case "P-521":
					curve = elliptic.P521()
				}
				if curve != nil {
					parsed[k.Kid] = &ecdsa.PublicKey{
						Curve: curve,
						X:     new(big.Int).SetBytes(xb),
						Y:     new(big.Int).SetBytes(yb),
					}
				}
			}
		}
	}

	j.mu.Lock()
	for k, v := range parsed {
		j.keys[k] = v
	}
	j.fetched = time.Now()
	pub, ok := j.keys[kid]
	j.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("JWKS kid %q not found", kid)
	}
	return pub, nil
}

// Authenticator unifies X-API-Key, Clerk JWKS, MS Entra OIDC, Fail-Closed Demo Bearer, and Loopback Dev Stub.
type Authenticator struct {
	Config         *config.Config
	APIKeys        APIKeyVerifier
	Identity       IdentityResolver
	ClerkJWKS      *JWKSKeySet
	EntraJWKS      *JWKSKeySet
	AllowBearer    bool // allow Authorization: Bearer polo_*/bidstack_* API key (true on MCP, optional on REST)
	Redis          *redis.Client
	Revocations    *UserRevocationStore
	PolicyProvider SecurityPolicyProvider
	Sessions       *SessionTracker
}

// NewAuthenticator creates a configured Authenticator with enterprise IAM revocation and session tracking.
func NewAuthenticator(cfg *config.Config, keys APIKeyVerifier, identity IdentityResolver) *Authenticator {
	return &Authenticator{
		Config:      cfg,
		APIKeys:     keys,
		Identity:    identity,
		ClerkJWKS:   NewJWKSKeySet(),
		EntraJWKS:   NewJWKSKeySet(),
		AllowBearer: true,
		Revocations: NewUserRevocationStore(nil),
		Sessions:    NewSessionTracker(nil),
	}
}

// ConfigureEnterpriseIAM attaches Redis, tenant security policy provider, revocation store, and session tracker.
func (a *Authenticator) ConfigureEnterpriseIAM(rdb *redis.Client, policyProvider SecurityPolicyProvider) {
	if a == nil {
		return
	}
	a.Redis = rdb
	a.PolicyProvider = policyProvider
	if a.Revocations == nil {
		a.Revocations = NewUserRevocationStore(rdb)
	} else {
		a.Revocations.Redis = rdb
	}
	if a.Sessions == nil {
		a.Sessions = NewSessionTracker(rdb)
	} else {
		a.Sessions.Redis = rdb
	}
}

// RevokeUser publishes an instant revocation entry (`tenant:{cid}:revoked_user:{uid}`),
// clears active sessions, and invalidates cached identity records for the tenant.
func (a *Authenticator) RevokeUser(ctx context.Context, companyID int, userRefs ...string) error {
	if a == nil {
		return nil
	}
	if a.Revocations == nil {
		a.Revocations = NewUserRevocationStore(a.Redis)
	}
	err := a.Revocations.RevokeUser(ctx, companyID, userRefs...)
	if a.Sessions != nil {
		a.Sessions.ClearSession(ctx, companyID, userRefs...)
	}
	if inv, ok := a.Identity.(interface{ Invalidate(context.Context, int) }); ok {
		inv.Invalidate(ctx, companyID)
	}
	return err
}

// UnrevokeUser clears revocation entries for a re-activated user and invalidates cached identity records.
func (a *Authenticator) UnrevokeUser(ctx context.Context, companyID int, userRefs ...string) error {
	if a == nil {
		return nil
	}
	var err error
	if a.Revocations != nil {
		err = a.Revocations.UnrevokeUser(ctx, companyID, userRefs...)
	}
	if inv, ok := a.Identity.(interface{ Invalidate(context.Context, int) }); ok {
		inv.Invalidate(ctx, companyID)
	}
	return err
}

// IsUserRevoked returns true if the actor has been deprovisioned/revoked.
func (a *Authenticator) IsUserRevoked(ctx context.Context, companyID int, actor *Actor) bool {
	if a == nil || actor == nil || actor.IsAPIKey {
		return false
	}
	if a.Revocations == nil {
		return false
	}
	return a.Revocations.IsRevoked(ctx, companyID, actor)
}

// AuthenticateSCIMBearer verifies Bearer or X-API-Key credentials for SCIM 2.0 endpoints,
// enforcing that the caller holds an API key with "scim" or "admin" scope (never public).
func (a *Authenticator) AuthenticateSCIMBearer(r *http.Request) (*Actor, int, error) {
	if a == nil {
		return nil, http.StatusUnauthorized, errors.New("authenticator unavailable")
	}
	rawKey := strings.TrimSpace(r.Header.Get("X-API-Key"))
	if rawKey == "" {
		authz := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(authz, "Bearer ") || strings.HasPrefix(authz, "bearer ") {
			rawKey = strings.TrimSpace(authz[7:])
		}
	}
	if rawKey == "" {
		return nil, http.StatusUnauthorized, errors.New("SCIM Bearer API key required")
	}
	actor, err := a.authenticateAPIKey(r.Context(), rawKey)
	if err != nil || actor == nil {
		return nil, http.StatusUnauthorized, errors.New("invalid or expired SCIM API key")
	}
	if !actor.APIKeyScopes["scim"] && !actor.APIKeyScopes["admin"] {
		return nil, http.StatusForbidden, errors.New(`SCIM API key requires "scim" or "admin" scope`)
	}
	return actor, http.StatusOK, nil
}

// Authenticate inspects request credentials in strict priority order and returns the resolved Actor.
func (a *Authenticator) Authenticate(r *http.Request) (*Actor, error) {
	ctx := r.Context()

	// 1. X-API-Key header (or Bearer polo_*/bidstack_* API key).
	if rawKey := strings.TrimSpace(r.Header.Get("X-API-Key")); rawKey != "" {
		return a.authenticateAPIKey(ctx, rawKey)
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(authz, "Bearer ") {
		token := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
		if a.AllowBearer && (strings.HasPrefix(token, "polo_") || strings.HasPrefix(token, "bidstack_")) {
			return a.authenticateAPIKey(ctx, token)
		}
		// 2. Fail-Closed Demo Bearer (prefixed `demo.`) when DEMO_MODE=true.
		if strings.HasPrefix(token, "demo.") {
			return a.authenticateDemoToken(r, token)
		}
		// 3. Clerk JWKS or Microsoft Entra ID OIDC JWT.
		return a.authenticateJWT(ctx, token)
	}

	// 4. Loopback-only Dev Stub (strictly forbidden in production/staging or from non-loopback IPs!).
	if !a.Config.IsProduction() && isLoopbackRemote(r.RemoteAddr) {
		if devUser := strings.TrimSpace(r.Header.Get("X-Dev-User-Id")); devUser != "" {
			return a.authenticateDevStub(r, devUser), nil
		}
	}

	return nil, errors.New("authentication required")
}

func (a *Authenticator) authenticateAPIKey(ctx context.Context, rawKey string) (*Actor, error) {
	if a.APIKeys == nil {
		return nil, errors.New("API key authentication unavailable")
	}
	info, err := a.APIKeys.VerifyAPIKey(ctx, rawKey)
	if err != nil || info == nil {
		return nil, errors.New("invalid or expired API key")
	}
	scopes := make(map[string]bool, len(info.Scopes))
	perms := make(map[string]bool, len(info.Scopes))
	for _, s := range info.Scopes {
		scopes[s] = true
		if CanonicalPermissionSet[s] {
			perms[s] = true
		}
	}
	return &Actor{
		UserID:           "apikey:" + info.ID,
		UserUUID:         info.LegacyUUID,
		Name:             info.Name,
		CompanyID:        info.CompanyID,
		CompanyUUID:      info.CompanyUUID,
		Roles:            []string{"API Key"},
		Permissions:      perms,
		IsAdmin:          false, // API keys are NEVER human admins (SEC-01).
		IsAPIKey:         true,
		APIKeyID:         info.ID,
		APIKeyHash:       HashAPIKey(rawKey),
		APIKeyScopes:     scopes,
		AuthMethod:       "api_key",
		AllowedCountries: info.AllowedCountries,
	}, nil
}

// SignDemoToken creates an HMAC-SHA256 demo bearer token + SEC-1 resume proof.
func SignDemoToken(secret string, companyID int, userID, role string, exp time.Time) (token string, resumeProof string) {
	payload := fmt.Sprintf("%d|%s|%s|%d", companyID, userID, NormalizeRoleName(role), exp.Unix())
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("demo-token-v1:"))
	mac.Write([]byte(payload))
	sig := hex.EncodeToString(mac.Sum(nil))
	encoded := base64.RawURLEncoding.EncodeToString([]byte(payload))
	token = "demo." + encoded + "." + sig

	rmac := hmac.New(sha256.New, []byte(secret))
	rmac.Write([]byte("demo-resume-v1:"))
	rmac.Write([]byte(token))
	resumeProof = hex.EncodeToString(rmac.Sum(nil))
	return token, resumeProof
}

func (a *Authenticator) authenticateDemoToken(r *http.Request, token string) (*Actor, error) {
	if !a.Config.DemoMode || config.IsInsecureSecret(a.Config.DemoSessionSecret) {
		return nil, errors.New("demo mode is disabled or misconfigured")
	}
	// Enforce SEC-1 resume proof header so leaked tokens alone cannot resume sessions without proof.
	resumeHeader := strings.TrimSpace(r.Header.Get("X-Polo-Demo-Resume"))
	if resumeHeader == "" {
		return nil, errors.New("missing X-Polo-Demo-Resume proof")
	}
	expectedResumeMac := hmac.New(sha256.New, []byte(a.Config.DemoSessionSecret))
	expectedResumeMac.Write([]byte("demo-resume-v1:"))
	expectedResumeMac.Write([]byte(token))
	expectedResume := hex.EncodeToString(expectedResumeMac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(resumeHeader), []byte(expectedResume)) != 1 {
		return nil, errors.New("invalid demo resume proof")
	}

	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != "demo" {
		return nil, errors.New("malformed demo token")
	}
	rawPayload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid demo token encoding")
	}
	mac := hmac.New(sha256.New, []byte(a.Config.DemoSessionSecret))
	mac.Write([]byte("demo-token-v1:"))
	mac.Write(rawPayload)
	expectedSig := hex.EncodeToString(mac.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(parts[2]), []byte(expectedSig)) != 1 {
		return nil, errors.New("invalid demo token signature")
	}

	fields := strings.Split(string(rawPayload), "|")
	if len(fields) != 4 {
		return nil, errors.New("invalid demo token payload")
	}
	companyID, err := strconv.Atoi(fields[0])
	if err != nil || companyID <= 0 {
		return nil, errors.New("invalid demo company")
	}
	expUnix, err := strconv.ParseInt(fields[3], 10, 64)
	if err != nil || time.Now().Unix() > expUnix {
		return nil, errors.New("demo token expired")
	}
	role := NormalizeRoleName(fields[2])
	perms := permissionsForRole(role)
	return &Actor{
		UserID:      fields[1],
		UserUUID:    fields[1],
		Name:        "Demo User (" + role + ")",
		CompanyID:   companyID,
		CompanyUUID: fmt.Sprintf("demo-org-%d", companyID),
		Roles:       []string{role},
		Permissions: perms,
		IsAdmin:     role == "Admin",
		IsAPIKey:    false,
		AuthMethod:  "demo",
	}, nil
}

func (a *Authenticator) authenticateJWT(ctx context.Context, rawToken string) (*Actor, error) {
	if a.Config.ClerkJWKSURL == "" && a.Config.EntraJWKSURL == "" && len(a.ClerkJWKS.keys) == 0 && len(a.EntraJWKS.keys) == 0 {
		return nil, errors.New("JWT verification not configured")
	}

	claims := jwt.MapClaims{}
	authMethod := "clerk_jwt"
	parsed, err := jwt.ParseWithClaims(rawToken, claims, func(tok *jwt.Token) (any, error) {
		switch tok.Method.(type) {
		case *jwt.SigningMethodRSA, *jwt.SigningMethodECDSA:
		default:
			return nil, fmt.Errorf("unexpected JWT signing alg: %v", tok.Header["alg"])
		}
		kid, _ := tok.Header["kid"].(string)
		iss, _ := claims["iss"].(string)
		if a.Config.EntraIssuer != "" && strings.EqualFold(iss, a.Config.EntraIssuer) {
			authMethod = "entra_oidc"
			return a.EntraJWKS.Lookup(ctx, a.Config.EntraJWKSURL, kid)
		}
		if pub, err := a.ClerkJWKS.Lookup(ctx, a.Config.ClerkJWKSURL, kid); err == nil {
			return pub, nil
		}
		if a.Config.EntraJWKSURL != "" || len(a.EntraJWKS.keys) > 0 {
			authMethod = "entra_oidc"
			return a.EntraJWKS.Lookup(ctx, a.Config.EntraJWKSURL, kid)
		}
		return nil, errors.New("unable to resolve JWKS key")
	}, jwt.WithValidMethods([]string{"RS256", "RS384", "RS512", "ES256", "ES384"}))
	if err != nil || !parsed.Valid {
		return nil, fmt.Errorf("invalid JWT: %v", err)
	}

	if authMethod == "entra_oidc" && a.Config.EntraAudience != "" {
		aud, _ := claims.GetAudience()
		matched := false
		for _, item := range aud {
			if item == a.Config.EntraAudience {
				matched = true
				break
			}
		}
		if !matched {
			return nil, errors.New("Entra OIDC audience mismatch")
		}
	}

	sub, _ := claims["sub"].(string)
	email, _ := claims["email"].(string)
	if email == "" {
		email, _ = claims["preferred_username"].(string)
	}
	if len(a.Config.SSOAllowedEmailDomains) > 0 {
		if !isEmailDomainAllowed(email, a.Config.SSOAllowedEmailDomains) {
			return nil, errors.New("email domain is not in SSO_ALLOWED_EMAIL_DOMAINS")
		}
	}

	companyID := 1
	if cid, ok := claims["company_id"].(float64); ok && int(cid) > 0 {
		companyID = int(cid)
	}

	authMethods, mfaVerified := ExtractAuthMethods(claims)
	oidcGroups := ExtractOIDCGroups(claims)

	var oidcGroupRoleMap map[string]string
	if a.PolicyProvider != nil {
		if pol, err := a.PolicyProvider.GetPolicy(ctx, companyID); err == nil && pol != nil {
			oidcGroupRoleMap = pol.OIDCGroupRoleMap
		}
	}

	if a.Identity != nil {
		resolved, err := a.Identity.ResolveUser(ctx, sub, email, companyID)
		if err != nil || resolved == nil {
			if err != nil {
				return nil, fmt.Errorf("identity resolution failed (fail-closed): %w", err)
			}
			return nil, errors.New("identity resolution returned empty actor (fail-closed)")
		}
		resolved.AuthMethod = authMethod
		resolved.AuthMethods = authMethods
		resolved.MFAVerified = mfaVerified
		if len(oidcGroups) > 0 {
			resolved.OIDCGroups = append([]string(nil), oidcGroups...)
		}
		// Refresh tenant policy using resolved companyID if different from JWT hint
		if a.PolicyProvider != nil && resolved.CompanyID > 0 && resolved.CompanyID != companyID {
			if pol, err := a.PolicyProvider.GetPolicy(ctx, resolved.CompanyID); err == nil && pol != nil {
				oidcGroupRoleMap = pol.OIDCGroupRoleMap
			}
		}
		if len(oidcGroupRoleMap) > 0 {
			SyncRolesFromOIDCGroups(resolved, oidcGroups, oidcGroupRoleMap)
		}
		return resolved, nil
	}
	if a.Config != nil && a.Config.IsProduction() {
		return nil, errors.New("identity resolver is required in production (fail-closed)")
	}

	name, _ := claims["name"].(string)
	if name == "" {
		name = email
	}
	var allowedCountries []string
	if rawCountries, ok := claims["allowed_countries"].([]any); ok {
		allowedCountries = make([]string, 0, len(rawCountries))
		for _, rc := range rawCountries {
			if s, ok := rc.(string); ok && s != "" {
				allowedCountries = append(allowedCountries, strings.ToUpper(s))
			}
		}
	}

	// Security invariant: when tenant oidc_group_role_map is active, NEVER trust raw unmapped
	// JWT role strings — map strictly via oidc_group_role_map (defaulting to Read-Only).
	var roles []string
	var perms map[string]bool
	var isAdmin bool
	if len(oidcGroupRoleMap) > 0 {
		mapped := MapOIDCGroupsToPoloRoles(oidcGroups, oidcGroupRoleMap)
		if len(mapped) == 0 {
			roles = []string{"Read-Only"}
			perms = permissionsForRole("Read-Only")
		} else {
			roles = mapped
			perms = make(map[string]bool)
			for _, mr := range mapped {
				for _, p := range CanonicalRolePermissions[mr] {
					perms[p] = true
				}
				if mr == "Admin" {
					isAdmin = true
				}
			}
		}
	} else {
		roleClaim, _ := claims["role"].(string)
		role := NormalizeRoleName(roleClaim)
		if role == "" {
			role = "Read-Only"
		}
		roles = []string{role}
		perms = permissionsForRole(role)
		isAdmin = role == "Admin"
	}

	return &Actor{
		UserID:           sub,
		UserUUID:         sub,
		Email:            email,
		Name:             name,
		CompanyID:        companyID,
		CompanyUUID:      fmt.Sprintf("company-%d", companyID),
		Roles:            roles,
		Permissions:      perms,
		IsAdmin:          isAdmin,
		IsAPIKey:         false,
		AuthMethod:       authMethod,
		MFAVerified:      mfaVerified,
		AuthMethods:      authMethods,
		OIDCGroups:       oidcGroups,
		AllowedCountries: allowedCountries,
	}, nil
}

func (a *Authenticator) authenticateDevStub(r *http.Request, devUser string) *Actor {
	role := NormalizeRoleName(r.Header.Get("X-Dev-Role"))
	if role == "" {
		role = "Admin"
	}
	companyID := 1
	if rawCID := strings.TrimSpace(r.Header.Get("X-Dev-Company-Id")); rawCID != "" {
		if n, err := strconv.Atoi(rawCID); err == nil && n > 0 {
			companyID = n
		}
	}
	odooUID := 2
	if rawUID := strings.TrimSpace(r.Header.Get("X-Dev-Odoo-Uid")); rawUID != "" {
		if n, err := strconv.Atoi(rawUID); err == nil && n > 0 {
			odooUID = n
		}
	}
	var countries []string
	if rawCountries := strings.TrimSpace(r.Header.Get("X-Dev-Countries")); rawCountries != "" {
		parts := strings.Split(rawCountries, ",")
		countries = make([]string, 0, len(parts))
		for _, p := range parts {
			if c := strings.TrimSpace(p); c != "" {
				countries = append(countries, strings.ToUpper(c))
			}
		}
	}
	var authMethods []string
	var mfaVerified bool
	if rawAMR := strings.TrimSpace(r.Header.Get("X-Dev-AMR")); rawAMR != "" {
		authMethods, mfaVerified = ExtractAuthMethods(jwt.MapClaims{"amr": rawAMR})
	}
	return &Actor{
		UserID:           devUser,
		UserUUID:         devUser,
		OdooUID:          odooUID,
		Email:            devUser + "@polo.local",
		Name:             "Dev " + devUser,
		CompanyID:        companyID,
		CompanyUUID:      fmt.Sprintf("company-%d", companyID),
		Roles:            []string{role},
		Permissions:      permissionsForRole(role),
		IsAdmin:          role == "Admin",
		IsAPIKey:         false,
		AuthMethod:       "dev_stub",
		MFAVerified:      mfaVerified,
		AuthMethods:      authMethods,
		AllowedCountries: countries,
	}
}

func permissionsForRole(role string) map[string]bool {
	canonical := NormalizeRoleName(role)
	list := CanonicalRolePermissions[canonical]
	out := make(map[string]bool, len(list))
	for _, p := range list {
		out[p] = true
	}
	return out
}

func isEmailDomainAllowed(email string, allowed []string) bool {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(email)), "@")
	if len(parts) != 2 || parts[1] == "" {
		return false
	}
	domain := parts[1]
	for _, a := range allowed {
		if strings.EqualFold(strings.TrimSpace(a), domain) {
			return true
		}
	}
	return false
}

func isLoopbackRemote(remoteAddr string) bool {
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// ValidateAPIKeyMintRequest enforces SEC-01:
//   - Requires human actor (IsAPIKey == false)
//   - Requires Admin role
//   - Validates every requested scope exists (explicitly allowing 'kam')
//   - Enforces requested scopes are a strict subset of caller's permissions!
func ValidateAPIKeyMintRequest(caller *Actor, requestedScopes []string) ([]string, error) {
	if caller == nil {
		return nil, errors.New("authentication required")
	}
	if caller.IsAPIKey {
		return nil, errors.New("SEC-01: API keys cannot mint other API keys; human administrator required")
	}
	if !caller.HasRole("Admin") {
		return nil, errors.New("SEC-01: only Administrators may mint API keys")
	}
	if len(requestedScopes) == 0 {
		return nil, errors.New("at least one scope must be specified")
	}
	normalized := make([]string, 0, len(requestedScopes))
	seen := make(map[string]bool, len(requestedScopes))
	for _, raw := range requestedScopes {
		scope := strings.TrimSpace(raw)
		if !IsValidAPIScope(scope) {
			return nil, fmt.Errorf("unknown or forbidden API key scope: %q", scope)
		}
		if seen[scope] {
			continue
		}
		requiredPerm := scope
		if scope == "scim" {
			requiredPerm = "users:write"
		} else if mapped, ok := MCPScopeRequiredPermissions[scope]; ok {
			requiredPerm = mapped
		}
		// Subset check against caller's actual granted permissions map (not wildcard admin bypass!).
		if !caller.Permissions[requiredPerm] {
			return nil, fmt.Errorf("SEC-01 privilege escalation blocked: caller lacks %q required to mint scope %q", requiredPerm, scope)
		}
		seen[scope] = true
		normalized = append(normalized, scope)
	}
	return normalized, nil
}

// RequireAuth middleware enforces valid authentication, rejects immediately deprovisioned users
// (`tenant:{cid}:revoked_user:{uid}` -> 401 user_deprovisioned), and stores Actor in context.
func (a *Authenticator) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actor, err := a.Authenticate(r)
		if err != nil {
			writeAuthError(w, http.StatusUnauthorized, "unauthorized", err.Error())
			return
		}
		if !actor.IsAPIKey && a.IsUserRevoked(r.Context(), actor.CompanyID, actor) {
			writeAuthError(w, http.StatusUnauthorized, "user_deprovisioned", ErrUserDeprovisioned.Error())
			return
		}
		next.ServeHTTP(w, r.WithContext(WithActor(r.Context(), actor)))
	})
}

// RequirePermission middleware enforces a canonical permission key.
func RequirePermission(perm string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			actor, ok := FromContext(r.Context())
			if !ok {
				writeAuthError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
				return
			}
			if !actor.HasPermission(perm) {
				writeAuthError(w, http.StatusForbidden, "forbidden", fmt.Sprintf("missing required permission %q", perm))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireRole middleware enforces canonical role membership.
func RequireRole(role string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			actor, ok := FromContext(r.Context())
			if !ok {
				writeAuthError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
				return
			}
			if !actor.HasRole(role) {
				writeAuthError(w, http.StatusForbidden, "forbidden", fmt.Sprintf("role %q is required", NormalizeRoleName(role)))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireHumanActor rejects API key callers on human-only endpoints (SEC-01, GDPR erasure/export, KAM approval).
func RequireHumanActor(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actor, ok := FromContext(r.Context())
		if !ok {
			writeAuthError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		if actor.IsAPIKey {
			writeAuthError(w, http.StatusForbidden, "human_actor_required", "this operation requires an authenticated human actor (API keys are forbidden)")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeAuthError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":   code,
		"message": msg,
	})
}
