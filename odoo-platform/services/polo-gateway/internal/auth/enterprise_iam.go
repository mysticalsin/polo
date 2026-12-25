package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/redis/go-redis/v9"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/odoo"
)

var (
	// ErrUserDeprovisioned indicates a user was revoked/deprovisioned (e.g. via SCIM 2.0).
	ErrUserDeprovisioned = errors.New("user account has been deprovisioned")
	// ErrSessionExpired indicates an interactive session exceeded idle or absolute timeout.
	ErrSessionExpired = errors.New("session expired")
	// ErrSessionIdleExpired indicates idle inactivity timeout was exceeded.
	ErrSessionIdleExpired = fmt.Errorf("%w: idle timeout exceeded", ErrSessionExpired)
	// ErrSessionAbsoluteExpired indicates maximum session lifetime was exceeded.
	ErrSessionAbsoluteExpired = fmt.Errorf("%w: absolute session lifetime exceeded", ErrSessionExpired)
)

// mfaAuthMethodValues lists RFC 8176 + Entra ID + Okta + Clerk AMR values proving MFA step-up.
// Plain password ("pwd") alone NEVER satisfies MFA step-up.
var mfaAuthMethodValues = map[string]bool{
	"mfa":       true,
	"hwk":       true,
	"webauthn":  true,
	"otp":       true,
	"totp":      true,
	"fido":      true,
	"swk":       true,
	"sms":       true,
	"rsa":       true,
	"ngcmfa":    true,
	"bio":       true,
	"fpt":       true,
	"face":      true,
	"iris":      true,
	"retina":    true,
	"pin":       true,
	"smartcard": true,
	"sc":        true,
}

// SecurityPolicy holds tenant-scoped enterprise IAM governance settings fetched from Odoo S2S.
type SecurityPolicy struct {
	CompanyID              int               `json:"company_id"`
	IPAllowlistCIDRs       []string          `json:"ip_allowlist_cidrs"`
	SessionIdleMinutes     int               `json:"session_idle_minutes"`
	SessionAbsoluteMinutes int               `json:"session_absolute_minutes"`
	RequireMFAForApprovals bool              `json:"require_mfa_for_approvals"`
	RequireDualControl     bool              `json:"require_dual_control"`
	OIDCGroupRoleMap       map[string]string `json:"oidc_group_role_map"`
	SCIMEnabled            bool              `json:"scim_enabled"`
	TrustProxyHeaders      bool              `json:"trust_proxy_headers"`
}

// Clone returns a deep copy safe for concurrent readers.
func (p *SecurityPolicy) Clone() *SecurityPolicy {
	if p == nil {
		return &SecurityPolicy{}
	}
	cp := *p
	if len(p.IPAllowlistCIDRs) > 0 {
		cp.IPAllowlistCIDRs = append([]string(nil), p.IPAllowlistCIDRs...)
	}
	if len(p.OIDCGroupRoleMap) > 0 {
		cp.OIDCGroupRoleMap = make(map[string]string, len(p.OIDCGroupRoleMap))
		for k, v := range p.OIDCGroupRoleMap {
			cp.OIDCGroupRoleMap[k] = v
		}
	}
	return &cp
}

// UnmarshalSecurityPolicy decodes either snake_case (Odoo S2S) or camelCase security policy payloads.
func UnmarshalSecurityPolicy(raw []byte) (*SecurityPolicy, error) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	// Support wrapped {"policy": {...}} or {"data": {...}} envelopes cleanly.
	if inner, ok := m["policy"].(map[string]any); ok {
		m = inner
	} else if inner, ok := m["data"].(map[string]any); ok {
		m = inner
	}
	return parseSecurityPolicyMap(m), nil
}

func parseSecurityPolicyMap(m map[string]any) *SecurityPolicy {
	pol := &SecurityPolicy{}
	if m == nil {
		return pol
	}
	pol.CompanyID = parseAnyInt(firstAny(m, "company_id", "companyId"))
	pol.IPAllowlistCIDRs = parseStringSlice(firstAny(m, "ip_allowlist_cidrs", "ipAllowlistCidrs", "ip_allowlist", "ipAllowlist"))
	pol.SessionIdleMinutes = parseAnyInt(firstAny(m,
		"session_idle_minutes", "sessionIdleMinutes",
		"session_idle_timeout_minutes", "sessionIdleTimeoutMinutes",
	))
	pol.SessionAbsoluteMinutes = parseAnyInt(firstAny(m,
		"session_absolute_minutes", "sessionAbsoluteMinutes",
	))
	if pol.SessionAbsoluteMinutes <= 0 {
		if hrs := parseAnyInt(firstAny(m, "session_absolute_timeout_hours", "sessionAbsoluteTimeoutHours")); hrs > 0 {
			pol.SessionAbsoluteMinutes = hrs * 60
		}
	}
	pol.RequireMFAForApprovals = parseAnyBool(firstAny(m,
		"require_mfa_for_approvals", "requireMfaForApprovals", "requireMFAForApprovals",
		"mfa_step_up_required", "mfaStepUpRequired",
	))
	pol.RequireDualControl = parseAnyBool(firstAny(m, "require_dual_control", "dualControlRequired", "requireDualControl"))
	pol.SCIMEnabled = parseAnyBool(firstAny(m, "scim_enabled", "scimEnabled"))
	pol.TrustProxyHeaders = parseAnyBool(firstAny(m, "trust_proxy_headers", "trustProxyHeaders"))

	rawMap := firstAny(m, "oidc_group_role_map", "oidcGroupRoleMap")
	switch mv := rawMap.(type) {
	case map[string]any:
		if len(mv) > 0 {
			pol.OIDCGroupRoleMap = make(map[string]string, len(mv))
			for k, v := range mv {
				if s, ok := v.(string); ok && strings.TrimSpace(k) != "" && strings.TrimSpace(s) != "" {
					pol.OIDCGroupRoleMap[strings.TrimSpace(k)] = strings.TrimSpace(s)
				}
			}
		}
	case string:
		if strings.TrimSpace(mv) != "" {
			var parsed map[string]string
			if json.Unmarshal([]byte(mv), &parsed) == nil && len(parsed) > 0 {
				pol.OIDCGroupRoleMap = parsed
			}
		}
	}
	return pol
}

func firstAny(m map[string]any, keys ...string) any {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			return v
		}
	}
	return nil
}

func parseAnyInt(v any) int {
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
	case string:
		i, _ := strconv.Atoi(strings.TrimSpace(tv))
		return i
	default:
		return 0
	}
}

func parseAnyBool(v any) bool {
	switch tv := v.(type) {
	case bool:
		return tv
	case string:
		b, _ := strconv.ParseBool(strings.TrimSpace(tv))
		return b
	case float64:
		return tv != 0
	default:
		return false
	}
}

func parseStringSlice(v any) []string {
	switch tv := v.(type) {
	case []string:
		out := make([]string, 0, len(tv))
		for _, s := range tv {
			if c := strings.TrimSpace(s); c != "" {
				out = append(out, c)
			}
		}
		return out
	case []any:
		out := make([]string, 0, len(tv))
		for _, item := range tv {
			if s, ok := item.(string); ok {
				if c := strings.TrimSpace(s); c != "" {
					out = append(out, c)
				}
			}
		}
		return out
	case string:
		trimmed := strings.TrimSpace(tv)
		if trimmed == "" {
			return nil
		}
		// Support JSON array string or CSV string
		if strings.HasPrefix(trimmed, "[") {
			var parsed []string
			if json.Unmarshal([]byte(trimmed), &parsed) == nil {
				return parseStringSlice(parsed)
			}
		}
		parts := strings.Split(trimmed, ",")
		return parseStringSlice(parts)
	default:
		return nil
	}
}

// SecurityPolicyProvider resolves per-tenant security policies with caching.
type SecurityPolicyProvider interface {
	GetPolicy(ctx context.Context, companyID int) (*SecurityPolicy, error)
	Invalidate(ctx context.Context, companyID int)
}

type cachedPolicyEntry struct {
	policy    *SecurityPolicy
	expiresAt time.Time
}

// OdooSecurityPolicyStore fetches tenant security policies from Odoo S2S
// `GET /polo/internal/v1/security/policy` and caches them for 60s in bounded LRU memory + Redis `tenant:{cid}:secpol`.
type OdooSecurityPolicyStore struct {
	Odoo     odoo.Client
	Redis    *redis.Client
	CacheTTL time.Duration
	Now      func() time.Time

	mu      sync.RWMutex
	cache   map[int]cachedPolicyEntry
	maxSize int
}

// NewOdooSecurityPolicyStore constructs a 60s cached tenant security policy provider.
func NewOdooSecurityPolicyStore(oc odoo.Client, rdb *redis.Client) *OdooSecurityPolicyStore {
	return &OdooSecurityPolicyStore{
		Odoo:     oc,
		Redis:    rdb,
		CacheTTL: 60 * time.Second,
		Now:      time.Now,
		cache:    make(map[int]cachedPolicyEntry, 64),
		maxSize:  2048,
	}
}

func (s *OdooSecurityPolicyStore) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *OdooSecurityPolicyStore) ttl() time.Duration {
	if s.CacheTTL > 0 {
		return s.CacheTTL
	}
	return 60 * time.Second
}

// SetStaticPolicy injects a policy directly into the local cache (useful for deterministic unit tests).
func (s *OdooSecurityPolicyStore) SetStaticPolicy(companyID int, pol *SecurityPolicy, ttl time.Duration) {
	if ttl <= 0 {
		ttl = s.ttl()
	}
	s.mu.Lock()
	if s.cache == nil {
		s.cache = make(map[int]cachedPolicyEntry, 64)
	}
	s.cache[companyID] = cachedPolicyEntry{
		policy:    pol.Clone(),
		expiresAt: s.now().Add(ttl),
	}
	s.mu.Unlock()
}

// Invalidate clears cached security policy for companyID from memory and Redis.
func (s *OdooSecurityPolicyStore) Invalidate(ctx context.Context, companyID int) {
	s.mu.Lock()
	delete(s.cache, companyID)
	s.mu.Unlock()
	if s.Redis != nil && companyID > 0 {
		_ = s.Redis.Del(ctx, fmt.Sprintf("tenant:%d:secpol", companyID)).Err()
	}
}

// GetPolicy returns the tenant's security policy.
// HIGH-3: On Odoo S2S outage or HTTP >= 400, NEVER overwrite or cache an empty fail-open
// policy for 60s. Returns the last-known-good stale policy if one exists alongside an error,
// or (nil, err) so production callers fail closed (503).
func (s *OdooSecurityPolicyStore) GetPolicy(ctx context.Context, companyID int) (*SecurityPolicy, error) {
	if companyID <= 0 {
		return &SecurityPolicy{}, nil
	}
	now := s.now()

	var stalePolicy *SecurityPolicy
	s.mu.RLock()
	if entry, ok := s.cache[companyID]; ok && entry.policy != nil {
		if now.Before(entry.expiresAt) {
			cp := entry.policy.Clone()
			s.mu.RUnlock()
			return cp, nil
		}
		stalePolicy = entry.policy.Clone()
	}
	s.mu.RUnlock()

	rKey := fmt.Sprintf("tenant:%d:secpol", companyID)
	if s.Redis != nil {
		if raw, err := s.Redis.Get(ctx, rKey).Bytes(); err == nil && len(raw) > 0 {
			if pol, err := UnmarshalSecurityPolicy(raw); err == nil {
				pol.CompanyID = companyID
				s.putLocal(companyID, pol, now)
				return pol.Clone(), nil
			}
		}
	}

	if s.Odoo == nil {
		if stalePolicy != nil {
			return stalePolicy, nil
		}
		return &SecurityPolicy{CompanyID: companyID}, nil
	}

	var rawMap map[string]any
	status, err := s.Odoo.CallS2S(ctx, http.MethodGet, "/polo/internal/v1/security/policy", companyID, nil, &rawMap)
	if err != nil || status >= 400 || rawMap == nil {
		fetchErr := err
		if fetchErr == nil {
			fetchErr = fmt.Errorf("security policy endpoint returned status %d", status)
		}
		if stalePolicy != nil {
			return stalePolicy, fetchErr
		}
		return nil, fetchErr
	}
	// Support {"policy": {...}} or {"data": {...}} or flat policy JSON
	if inner, ok := rawMap["policy"].(map[string]any); ok {
		rawMap = inner
	} else if inner, ok := rawMap["data"].(map[string]any); ok {
		rawMap = inner
	}
	pol := parseSecurityPolicyMap(rawMap)
	pol.CompanyID = companyID

	s.putLocal(companyID, pol, now)
	if s.Redis != nil {
		if encoded, merr := json.Marshal(pol); merr == nil {
			_ = s.Redis.Set(ctx, rKey, encoded, s.ttl()).Err()
		}
	}
	return pol.Clone(), nil
}

func (s *OdooSecurityPolicyStore) putLocal(companyID int, pol *SecurityPolicy, now time.Time) {
	s.mu.Lock()
	if s.cache == nil {
		s.cache = make(map[int]cachedPolicyEntry, 64)
	}
	maxSz := s.maxSize
	if maxSz <= 0 {
		maxSz = 2048
	}
	if len(s.cache) >= maxSz {
		for k, v := range s.cache {
			if !now.Before(v.expiresAt) {
				delete(s.cache, k)
			}
		}
		if len(s.cache) >= maxSz {
			s.cache = make(map[int]cachedPolicyEntry, 64)
		}
	}
	s.cache[companyID] = cachedPolicyEntry{
		policy:    pol.Clone(),
		expiresAt: now.Add(s.ttl()),
	}
	s.mu.Unlock()
}

func isLocalOrPrivateProxyIP(rawIP string) bool {
	ip := net.ParseIP(strings.TrimSpace(rawIP))
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.IsLoopback() || ip.IsPrivate()
}

// ExtractClientIP extracts the client IP from r.RemoteAddr, honoring X-Forwarded-For ONLY
// when trustProxy is explicitly enabled AND the immediate TCP peer is a trusted reverse proxy.
// HIGH-2: Walks X-Forwarded-For strictly RIGHT-TO-LEFT so attacker-injected leftmost entries
// (e.g. `X-Forwarded-For: 10.50.1.5, 203.0.113.99`) can NEVER spoof the tenant IP allowlist.
func ExtractClientIP(r *http.Request, trustProxy bool, trustedProxyCIDRs []string) string {
	remoteIP := stripPort(r.RemoteAddr)
	if !trustProxy {
		return remoteIP
	}
	if len(trustedProxyCIDRs) > 0 {
		if !IPMatchesAllowlist(remoteIP, trustedProxyCIDRs) {
			return remoteIP
		}
	} else if !isLocalOrPrivateProxyIP(remoteIP) {
		// Direct public internet peer cannot spoof proxy headers when no explicit proxy CIDRs are configured
		return remoteIP
	}

	xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For"))
	if xff == "" {
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if parsed := net.ParseIP(stripPort(xri)); parsed != nil {
				return parsed.String()
			}
		}
		return remoteIP
	}
	// Walk X-Forwarded-For strictly from RIGHT to LEFT:
	// - When trustedProxyCIDRs is configured, skip trusted proxy hops and return the first untrusted IP.
	// - When trustedProxyCIDRs is empty, return the RIGHTMOST valid IP (appended by immediate Nginx/LB).
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		cand := stripPort(parts[i])
		if parsed := net.ParseIP(cand); parsed != nil {
			if len(trustedProxyCIDRs) == 0 || !IPMatchesAllowlist(parsed.String(), trustedProxyCIDRs) {
				return parsed.String()
			}
		}
	}
	return remoteIP
}

func stripPort(addr string) string {
	trimmed := strings.TrimSpace(addr)
	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		return strings.Trim(host, "[]")
	}
	return strings.Trim(trimmed, "[]")
}

// IPMatchesAllowlist returns true if ipStr matches at least one CIDR block or bare IP in allowlist.
// Returns false on invalid IP or empty allowlist.
func IPMatchesAllowlist(ipStr string, allowlist []string) bool {
	ip := net.ParseIP(stripPort(ipStr))
	if ip == nil || len(allowlist) == 0 {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	for _, raw := range allowlist {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			if _, network, err := net.ParseCIDR(entry); err == nil && network.Contains(ip) {
				return true
			}
			continue
		}
		if allowedIP := net.ParseIP(entry); allowedIP != nil {
			if v4 := allowedIP.To4(); v4 != nil {
				allowedIP = v4
			}
			if ip.Equal(allowedIP) {
				return true
			}
		}
	}
	return false
}

// UserRevocationStore tracks immediately deprovisioned users via Redis `tenant:{cid}:revoked_user:{uid}`
// plus a bounded in-memory mirror for instant zero-latency enforcement and Redis-less test parity.
type UserRevocationStore struct {
	Redis *redis.Client
	TTL   time.Duration

	mu      sync.RWMutex
	revoked map[string]time.Time // tenant:{cid}:revoked_user:{uid} -> expiresAt
	maxSize int
}

// NewUserRevocationStore constructs a tenant-scoped deprovisioned-user revocation ledger.
func NewUserRevocationStore(rdb *redis.Client) *UserRevocationStore {
	return &UserRevocationStore{
		Redis:   rdb,
		TTL:     30 * 24 * time.Hour,
		revoked: make(map[string]time.Time, 128),
		maxSize: 20000,
	}
}

func revocationKey(companyID int, userRef string) string {
	return fmt.Sprintf("tenant:%d:revoked_user:%s", companyID, strings.ToLower(strings.TrimSpace(userRef)))
}

// RevokeUser publishes revocation entries for every supplied user identifier (UID, UUID, email/login).
func (s *UserRevocationStore) RevokeUser(ctx context.Context, companyID int, userRefs ...string) error {
	if s == nil || companyID <= 0 {
		return nil
	}
	ttl := s.TTL
	if ttl <= 0 {
		ttl = 30 * 24 * time.Hour
	}
	now := time.Now().UTC()
	exp := now.Add(ttl)

	var firstErr error
	s.mu.Lock()
	if s.revoked == nil {
		s.revoked = make(map[string]time.Time, 128)
	}
	if s.maxSize > 0 && len(s.revoked) > s.maxSize {
		for k, v := range s.revoked {
			if now.After(v) {
				delete(s.revoked, k)
			}
		}
	}
	keys := make([]string, 0, len(userRefs))
	for _, ref := range userRefs {
		clean := strings.TrimSpace(ref)
		if clean == "" || clean == "0" {
			continue
		}
		k := revocationKey(companyID, clean)
		s.revoked[k] = exp
		keys = append(keys, k)
	}
	s.mu.Unlock()

	if s.Redis != nil {
		for _, k := range keys {
			if err := s.Redis.Set(ctx, k, now.Format(time.RFC3339), ttl).Err(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

// UnrevokeUser clears revocation entries when a previously deactivated user is re-activated via SCIM.
func (s *UserRevocationStore) UnrevokeUser(ctx context.Context, companyID int, userRefs ...string) error {
	if s == nil || companyID <= 0 {
		return nil
	}
	keys := make([]string, 0, len(userRefs))
	s.mu.Lock()
	for _, ref := range userRefs {
		clean := strings.TrimSpace(ref)
		if clean == "" || clean == "0" {
			continue
		}
		k := revocationKey(companyID, clean)
		delete(s.revoked, k)
		keys = append(keys, k)
	}
	s.mu.Unlock()

	if s.Redis != nil && len(keys) > 0 {
		return s.Redis.Del(ctx, keys...).Err()
	}
	return nil
}

// IsRevoked returns true if any identifier for the actor is marked revoked in local memory or Redis.
func (s *UserRevocationStore) IsRevoked(ctx context.Context, companyID int, actor *Actor) bool {
	if s == nil || actor == nil || companyID <= 0 {
		return false
	}
	refs := actorIdentifiers(actor)
	if len(refs) == 0 {
		return false
	}
	now := time.Now().UTC()

	s.mu.RLock()
	for _, ref := range refs {
		k := revocationKey(companyID, ref)
		if exp, ok := s.revoked[k]; ok && now.Before(exp) {
			s.mu.RUnlock()
			return true
		}
	}
	s.mu.RUnlock()

	if s.Redis != nil {
		for _, ref := range refs {
			k := revocationKey(companyID, ref)
			if n, err := s.Redis.Exists(ctx, k).Result(); err == nil && n > 0 {
				// Warm local cache
				s.mu.Lock()
				if s.revoked == nil {
					s.revoked = make(map[string]time.Time, 128)
				}
				s.revoked[k] = now.Add(5 * time.Minute)
				s.mu.Unlock()
				return true
			}
		}
	}
	return false
}

func actorIdentifiers(actor *Actor) []string {
	if actor == nil {
		return nil
	}
	seen := make(map[string]struct{}, 4)
	add := func(v string) {
		c := strings.ToLower(strings.TrimSpace(v))
		if c != "" && c != "0" {
			seen[c] = struct{}{}
		}
	}
	add(actor.UserID)
	add(actor.UserUUID)
	if actor.OdooUID > 0 {
		add(strconv.Itoa(actor.OdooUID))
	}
	add(actor.Email)
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	return out
}

// SessionState stores per-tenant interactive session start and last-activity timestamps.
type SessionState struct {
	StartedAtUnixNano      int64 `json:"startedAtUnixNano"`
	LastActivityAtUnixNano int64 `json:"lastActivityAtUnixNano"`
}

// SessionTracker enforces per-tenant idle & absolute session timeouts using Redis `tenant:{cid}:sess:{uid}`
// with a bounded local map fallback.
type SessionTracker struct {
	Redis *redis.Client
	Now   func() time.Time

	mu       sync.Mutex
	sessions map[string]SessionState
	maxSize  int
}

// NewSessionTracker creates a thread-safe per-tenant session tracker.
func NewSessionTracker(rdb *redis.Client) *SessionTracker {
	return &SessionTracker{
		Redis:    rdb,
		Now:      time.Now,
		sessions: make(map[string]SessionState, 256),
		maxSize:  50000,
	}
}

func sessionKey(companyID int, userID string) string {
	return fmt.Sprintf("tenant:%d:sess:%s", companyID, strings.TrimSpace(userID))
}

func (t *SessionTracker) now() time.Time {
	if t.Now != nil {
		return t.Now()
	}
	return time.Now()
}

// TouchAndValidate verifies session idle & absolute limits for (companyID, userID) and updates last-activity.
// If idleMinutes <= 0 && absoluteMinutes <= 0, no session timeout is enforced.
func (t *SessionTracker) TouchAndValidate(ctx context.Context, companyID int, userID string, idleMinutes, absoluteMinutes int) error {
	if t == nil || companyID <= 0 || strings.TrimSpace(userID) == "" {
		return nil
	}
	if idleMinutes <= 0 && absoluteMinutes <= 0 {
		return nil
	}

	key := sessionKey(companyID, userID)
	now := t.now()
	nowNano := now.UnixNano()

	var state SessionState
	var found bool

	if t.Redis != nil {
		if raw, err := t.Redis.Get(ctx, key).Bytes(); err == nil && len(raw) > 0 {
			if json.Unmarshal(raw, &state) == nil && state.StartedAtUnixNano > 0 {
				found = true
			}
		}
	}
	if !found {
		t.mu.Lock()
		if s, ok := t.sessions[key]; ok && s.StartedAtUnixNano > 0 {
			state = s
			found = true
		}
		t.mu.Unlock()
	}

	if found {
		lastAct := time.Unix(0, state.LastActivityAtUnixNano)
		startedAt := time.Unix(0, state.StartedAtUnixNano)
		if idleMinutes > 0 && now.Sub(lastAct) > time.Duration(idleMinutes)*time.Minute {
			t.ClearSession(ctx, companyID, userID)
			return ErrSessionIdleExpired
		}
		if absoluteMinutes > 0 && now.Sub(startedAt) > time.Duration(absoluteMinutes)*time.Minute {
			t.ClearSession(ctx, companyID, userID)
			return ErrSessionAbsoluteExpired
		}
		state.LastActivityAtUnixNano = nowNano
	} else {
		state = SessionState{
			StartedAtUnixNano:      nowNano,
			LastActivityAtUnixNano: nowNano,
		}
	}

	ttl := 24 * time.Hour
	if absoluteMinutes > 0 {
		if d := time.Duration(absoluteMinutes) * time.Minute; d > ttl {
			ttl = d
		}
	}
	if idleMinutes > 0 {
		if d := time.Duration(idleMinutes) * time.Minute; d > ttl {
			ttl = d
		}
	}

	t.mu.Lock()
	if t.sessions == nil {
		t.sessions = make(map[string]SessionState, 256)
	}
	if t.maxSize > 0 && len(t.sessions) >= t.maxSize {
		t.sessions = make(map[string]SessionState, 256)
	}
	t.sessions[key] = state
	t.mu.Unlock()

	if t.Redis != nil {
		if raw, err := json.Marshal(state); err == nil {
			_ = t.Redis.Set(ctx, key, raw, ttl).Err()
		}
	}
	return nil
}

// ClearSession removes active session state for one or more user identifiers in companyID.
func (t *SessionTracker) ClearSession(ctx context.Context, companyID int, userRefs ...string) {
	if t == nil || companyID <= 0 {
		return
	}
	keys := make([]string, 0, len(userRefs))
	t.mu.Lock()
	for _, ref := range userRefs {
		clean := strings.TrimSpace(ref)
		if clean == "" || clean == "0" {
			continue
		}
		k := sessionKey(companyID, clean)
		delete(t.sessions, k)
		keys = append(keys, k)
	}
	t.mu.Unlock()
	if t.Redis != nil && len(keys) > 0 {
		_ = t.Redis.Del(ctx, keys...).Err()
	}
}

// ExtractAuthMethods parses the JWT `amr` claim (array or space-delimited string) and
// returns normalized auth method strings plus whether MFA step-up was verified.
func ExtractAuthMethods(claims jwt.MapClaims) ([]string, bool) {
	if claims == nil {
		return nil, false
	}
	raw, exists := claims["amr"]
	if !exists || raw == nil {
		return nil, false
	}
	var methods []string
	switch v := raw.(type) {
	case []string:
		for _, item := range v {
			if c := strings.ToLower(strings.TrimSpace(item)); c != "" {
				methods = append(methods, c)
			}
		}
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				if c := strings.ToLower(strings.TrimSpace(s)); c != "" {
					methods = append(methods, c)
				}
			}
		}
	case string:
		for _, part := range strings.FieldsFunc(v, func(r rune) bool { return r == ' ' || r == ',' }) {
			if c := strings.ToLower(strings.TrimSpace(part)); c != "" {
				methods = append(methods, c)
			}
		}
	}
	mfa := false
	for _, m := range methods {
		if mfaAuthMethodValues[m] {
			mfa = true
			break
		}
	}
	return methods, mfa
}

// ExtractOIDCGroups extracts `groups` and `roles` string slices from verified OIDC/Entra/Clerk JWT claims.
// Raw claims are NEVER trusted directly as Polo RBAC roles; they must pass through SyncRolesFromOIDCGroups.
func ExtractOIDCGroups(claims jwt.MapClaims) []string {
	if claims == nil {
		return nil
	}
	seen := make(map[string]struct{})
	out := make([]string, 0)
	add := func(raw any) {
		switch tv := raw.(type) {
		case []string:
			for _, s := range tv {
				if c := strings.TrimSpace(s); c != "" {
					if _, dup := seen[c]; !dup {
						seen[c] = struct{}{}
						out = append(out, c)
					}
				}
			}
		case []any:
			for _, item := range tv {
				if s, ok := item.(string); ok {
					if c := strings.TrimSpace(s); c != "" {
						if _, dup := seen[c]; !dup {
							seen[c] = struct{}{}
							out = append(out, c)
						}
					}
				}
			}
		case string:
			if c := strings.TrimSpace(tv); c != "" {
				if _, dup := seen[c]; !dup {
					seen[c] = struct{}{}
					out = append(out, c)
				}
			}
		}
	}
	add(claims["groups"])
	add(claims["roles"])
	return out
}

// MapOIDCGroupsToPoloRoles deterministically maps verified OIDC groups through the tenant's
// explicit `oidc_group_role_map` policy, rejecting any unmapped or non-canonical role names.
func MapOIDCGroupsToPoloRoles(oidcGroups []string, groupRoleMap map[string]string) []string {
	if len(oidcGroups) == 0 || len(groupRoleMap) == 0 {
		return nil
	}
	lowerMap := make(map[string]string, len(groupRoleMap))
	for k, v := range groupRoleMap {
		lowerMap[strings.ToLower(strings.TrimSpace(k))] = v
	}

	seen := make(map[string]struct{})
	mapped := make([]string, 0)
	for _, g := range oidcGroups {
		clean := strings.TrimSpace(g)
		if clean == "" {
			continue
		}
		target, ok := groupRoleMap[clean]
		if !ok {
			target, ok = lowerMap[strings.ToLower(clean)]
		}
		if !ok {
			continue
		}
		canonical := NormalizeRoleName(target)
		if _, exists := CanonicalRolePermissions[canonical]; !exists {
			continue
		}
		if _, dup := seen[canonical]; !dup {
			seen[canonical] = struct{}{}
			mapped = append(mapped, canonical)
		}
	}
	return mapped
}

// SyncRolesFromOIDCGroups merges policy-mapped OIDC roles and their canonical permissions into actor.
// Unmapped groups are strictly ignored (never granting implicit privilege escalation).
func SyncRolesFromOIDCGroups(actor *Actor, oidcGroups []string, groupRoleMap map[string]string) {
	if actor == nil {
		return
	}
	if len(oidcGroups) > 0 {
		actor.OIDCGroups = append([]string(nil), oidcGroups...)
	}
	mapped := MapOIDCGroupsToPoloRoles(oidcGroups, groupRoleMap)
	if len(mapped) == 0 {
		return
	}
	roleSet := make(map[string]struct{}, len(actor.Roles)+len(mapped))
	for _, r := range actor.Roles {
		if norm := NormalizeRoleName(r); norm != "" {
			roleSet[norm] = struct{}{}
		}
	}
	if actor.Permissions == nil {
		actor.Permissions = make(map[string]bool)
	}
	for _, role := range mapped {
		if _, exists := roleSet[role]; !exists {
			roleSet[role] = struct{}{}
			actor.Roles = append(actor.Roles, role)
		}
		for _, perm := range CanonicalRolePermissions[role] {
			actor.Permissions[perm] = true
		}
		if role == "Admin" {
			actor.IsAdmin = true
		}
	}
}
