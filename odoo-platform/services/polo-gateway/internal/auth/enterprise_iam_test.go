package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/config"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/odoo"
)

func TestEnterpriseIAM_OIDCGroupMapping_And_MFAExtraction(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}

	policyStore := NewOdooSecurityPolicyStore(nil, nil)
	policyStore.SetStaticPolicy(7, &SecurityPolicy{
		CompanyID: 7,
		OIDCGroupRoleMap: map[string]string{
			"entra-bank-presales": "Presales",
			"entra-bank-kam":      "Key Account Manager",
		},
		RequireMFAForApprovals: true,
	}, time.Minute)

	cfg := &config.Config{Environment: "development"}
	authz := NewAuthenticator(cfg, NewStaticAPIKeyStore(), nil)
	authz.ConfigureEnterpriseIAM(nil, policyStore)
	authz.EntraJWKS.AddStaticKey("kid-entra", &privKey.PublicKey)

	sign := func(claims jwt.MapClaims) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = "kid-entra"
		s, err := tok.SignedString(privKey)
		if err != nil {
			t.Fatalf("sign jwt: %v", err)
		}
		return s
	}

	// 1. Mapped OIDC group grants mapped Polo role + permissions, AND MFA amr=["pwd","mfa"] sets MFAVerified=true!
	tokMFA := sign(jwt.MapClaims{
		"sub":        "banker-1",
		"email":      "claire@bank.eu",
		"company_id": float64(7),
		"groups":     []string{"entra-bank-presales", "unmapped-super-admin"},
		"amr":        []string{"pwd", "mfa"},
		"exp":        time.Now().Add(time.Hour).Unix(),
	})
	req1 := httptest.NewRequest(http.MethodGet, "/api/v1/opportunities", nil)
	req1.Header.Set("Authorization", "Bearer "+tokMFA)
	actor1, err := authz.Authenticate(req1)
	if err != nil {
		t.Fatalf("auth MFA JWT failed: %v", err)
	}
	if !actor1.MFAVerified {
		t.Fatalf("expected MFAVerified=true for amr=[pwd,mfa], got %+v", actor1.AuthMethods)
	}
	if !actor1.HasRole("Presales") || actor1.HasRole("Admin") || actor1.IsAdmin {
		t.Fatalf("expected mapped Presales role and NO Admin escalation, got roles=%v isAdmin=%v", actor1.Roles, actor1.IsAdmin)
	}
	if !actor1.HasPermission("proposals:write") || actor1.HasPermission("audit-log:read") {
		t.Fatalf("unexpected permissions for mapped Presales role: %+v", actor1.Permissions)
	}

	// 2. SECURITY INVARIANT: Raw unmapped JWT role="Admin" and groups=["Admin"] MUST be ignored when policy map is active!
	tokEscalation := sign(jwt.MapClaims{
		"sub":        "banker-2",
		"email":      "eve@bank.eu",
		"company_id": float64(7),
		"role":       "Admin",
		"roles":      []string{"Admin", "SuperAdmin"},
		"groups":     []string{"some-unmapped-group"},
		"amr":        []string{"pwd"}, // password-only -> NOT MFA!
		"exp":        time.Now().Add(time.Hour).Unix(),
	})
	req2 := httptest.NewRequest(http.MethodGet, "/api/v1/opportunities", nil)
	req2.Header.Set("Authorization", "Bearer "+tokEscalation)
	actor2, err := authz.Authenticate(req2)
	if err != nil {
		t.Fatalf("auth unmapped JWT failed: %v", err)
	}
	if actor2.IsAdmin || actor2.HasRole("Admin") || actor2.HasPermission("users:write") {
		t.Fatalf("SECURITY VIOLATION: raw unmapped JWT role=Admin bypassed oidc_group_role_map! actor=%+v", actor2)
	}
	if !actor2.HasRole("Read-Only") {
		t.Fatalf("expected unmapped JWT user to default strictly to Read-Only, got %v", actor2.Roles)
	}
	if actor2.MFAVerified {
		t.Fatalf("password-only amr=[pwd] MUST NOT set MFAVerified=true")
	}

	// 3. Hardware key / WebAuthn / OTP amr claims all verify MFA step-up
	for _, amr := range [][]string{{"hwk"}, {"webauthn"}, {"otp"}, {"pwd", "totp"}} {
		methods, ok := ExtractAuthMethods(jwt.MapClaims{"amr": amr})
		if !ok || len(methods) == 0 {
			t.Fatalf("expected MFAVerified=true for amr=%v, got ok=%v methods=%v", amr, ok, methods)
		}
	}
	if _, ok := ExtractAuthMethods(jwt.MapClaims{"amr": []string{"pwd"}}); ok {
		t.Fatalf("pwd alone must not satisfy MFA")
	}
}

func TestEnterpriseIAM_DeprovisionedUserInstantRejection(t *testing.T) {
	cfg := &config.Config{Environment: "development"}
	authz := NewAuthenticator(cfg, NewStaticAPIKeyStore(), nil)

	protected := authz.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	makeReq := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/opportunities", nil)
		req.RemoteAddr = "127.0.0.1:41000"
		req.Header.Set("X-Dev-User-Id", "banker-42")
		req.Header.Set("X-Dev-Odoo-Uid", "42")
		req.Header.Set("X-Dev-Company-Id", "7")
		rec := httptest.NewRecorder()
		protected.ServeHTTP(rec, req)
		return rec
	}

	// Before deprovisioning -> 200 OK
	if rec := makeReq(); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 before deprovisioning, got %d", rec.Code)
	}

	// Instant SCIM revocation -> very next request MUST be 401 user_deprovisioned!
	if err := authz.RevokeUser(context.Background(), 7, "42", "banker-42"); err != nil {
		t.Fatalf("RevokeUser failed: %v", err)
	}
	recRevoked := makeReq()
	if recRevoked.Code != http.StatusUnauthorized || !strings.Contains(recRevoked.Body.String(), "user_deprovisioned") {
		t.Fatalf("expected 401 user_deprovisioned immediately after revocation, got %d %s", recRevoked.Code, recRevoked.Body.String())
	}

	// Tenant isolation: user 42 in company 8 is NOT affected by company 7 revocation!
	reqOtherTenant := httptest.NewRequest(http.MethodGet, "/api/v1/opportunities", nil)
	reqOtherTenant.RemoteAddr = "127.0.0.1:41000"
	reqOtherTenant.Header.Set("X-Dev-User-Id", "banker-42")
	reqOtherTenant.Header.Set("X-Dev-Odoo-Uid", "42")
	reqOtherTenant.Header.Set("X-Dev-Company-Id", "8")
	recOther := httptest.NewRecorder()
	protected.ServeHTTP(recOther, reqOtherTenant)
	if recOther.Code != http.StatusOK {
		t.Fatalf("tenant 8 user must not be affected by tenant 7 revocation, got %d", recOther.Code)
	}

	// Re-activation clears revocation
	_ = authz.UnrevokeUser(context.Background(), 7, "42", "banker-42")
	if rec := makeReq(); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 after unrevocation, got %d", rec.Code)
	}
}

func TestEnterpriseIAM_IPAllowlist_And_TrustedProxyExtraction(t *testing.T) {
	allowlist := []string{"10.20.0.0/16", "198.51.100.7", "2001:db8:abcd::/48"}

	if !IPMatchesAllowlist("10.20.4.55", allowlist) {
		t.Fatalf("expected 10.20.4.55 inside 10.20.0.0/16")
	}
	if !IPMatchesAllowlist("198.51.100.7", allowlist) {
		t.Fatalf("expected bare IP 198.51.100.7 to match")
	}
	if !IPMatchesAllowlist("2001:db8:abcd::1", allowlist) {
		t.Fatalf("expected IPv6 inside 2001:db8:abcd::/48 to match")
	}
	if IPMatchesAllowlist("203.0.113.99", allowlist) {
		t.Fatalf("expected 203.0.113.99 to be rejected")
	}

	// Spoofed X-Forwarded-For MUST be ignored when trustProxy=false!
	reqSpoof := httptest.NewRequest(http.MethodGet, "/api/v1/accounts", nil)
	reqSpoof.RemoteAddr = "203.0.113.99:50000"
	reqSpoof.Header.Set("X-Forwarded-For", "10.20.1.5")
	if ip := ExtractClientIP(reqSpoof, false, nil); ip != "203.0.113.99" {
		t.Fatalf("spoofed XFF must be ignored when trustProxy=false, got %q", ip)
	}

	// Trusted proxy honors X-Forwarded-For when RemoteAddr is in trustedProxyCIDRs
	reqProxy := httptest.NewRequest(http.MethodGet, "/api/v1/accounts", nil)
	reqProxy.RemoteAddr = "127.0.0.1:50000"
	reqProxy.Header.Set("X-Forwarded-For", "10.20.1.5, 127.0.0.1")
	if ip := ExtractClientIP(reqProxy, true, []string{"127.0.0.0/8"}); ip != "10.20.1.5" {
		t.Fatalf("expected client IP 10.20.1.5 from trusted proxy XFF, got %q", ip)
	}

	// HIGH-2: Attacker injects allowlisted IP as leftmost XFF entry behind Nginx/LB.
	// Right-to-left parsing MUST return the rightmost untrusted IP (203.0.113.99), NEVER 10.20.1.5!
	reqSpoofLeft := httptest.NewRequest(http.MethodGet, "/api/v1/accounts", nil)
	reqSpoofLeft.RemoteAddr = "127.0.0.1:50000"
	reqSpoofLeft.Header.Set("X-Forwarded-For", "10.20.1.5, 203.0.113.99")
	if ip := ExtractClientIP(reqSpoofLeft, true, []string{"127.0.0.0/8"}); ip != "203.0.113.99" {
		t.Fatalf("HIGH-2 VIOLATION: spoofed leftmost XFF bypassed right-to-left extraction! got %q", ip)
	}
	if ip := ExtractClientIP(reqSpoofLeft, true, nil); ip != "203.0.113.99" {
		t.Fatalf("HIGH-2 VIOLATION: empty trustedProxyCIDRs must return rightmost XFF IP, got %q", ip)
	}
	if IPMatchesAllowlist(ExtractClientIP(reqSpoofLeft, true, []string{"127.0.0.0/8"}), allowlist) {
		t.Fatalf("HIGH-2 VIOLATION: attacker IP 203.0.113.99 matched allowlist via spoofed XFF")
	}

	// HIGH-2: Direct public internet peer cannot spoof XFF even if trustProxy=true and trustedProxyCIDRs is empty
	reqPublicPeer := httptest.NewRequest(http.MethodGet, "/api/v1/accounts", nil)
	reqPublicPeer.RemoteAddr = "203.0.113.77:54321"
	reqPublicPeer.Header.Set("X-Forwarded-For", "10.20.1.5")
	if ip := ExtractClientIP(reqPublicPeer, true, nil); ip != "203.0.113.77" {
		t.Fatalf("HIGH-2 VIOLATION: public peer spoofed XFF with empty trustedProxyCIDRs! got %q", ip)
	}
}

func TestEnterpriseIAM_SessionIdleAndAbsoluteTimeouts(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	tracker := NewSessionTracker(nil)
	tracker.Now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	ctx := context.Background()
	// First request starts session (idle=15m, absolute=60m)
	if err := tracker.TouchAndValidate(ctx, 1, "u1", 15, 60); err != nil {
		t.Fatalf("initial touch failed: %v", err)
	}
	// Activity after 10m keeps session alive
	advance(10 * time.Minute)
	if err := tracker.TouchAndValidate(ctx, 1, "u1", 15, 60); err != nil {
		t.Fatalf("touch at 10m failed: %v", err)
	}
	// Inactivity of 16m triggers idle expiration
	advance(16 * time.Minute)
	if err := tracker.TouchAndValidate(ctx, 1, "u1", 15, 60); !errors.Is(err, ErrSessionIdleExpired) {
		t.Fatalf("expected ErrSessionIdleExpired, got %v", err)
	}

	// New session stays active every 10m but hits absolute 60m ceiling at 61m!
	if err := tracker.TouchAndValidate(ctx, 1, "u2", 15, 60); err != nil {
		t.Fatalf("u2 start failed: %v", err)
	}
	for i := 0; i < 5; i++ {
		advance(10 * time.Minute)
		if err := tracker.TouchAndValidate(ctx, 1, "u2", 15, 60); err != nil {
			t.Fatalf("u2 touch %d failed: %v", i, err)
		}
	}
	advance(11 * time.Minute) // total elapsed = 61m (> 60m absolute), idle = 11m (< 15m idle)
	if err := tracker.TouchAndValidate(ctx, 1, "u2", 15, 60); !errors.Is(err, ErrSessionAbsoluteExpired) {
		t.Fatalf("expected ErrSessionAbsoluteExpired at 61m, got %v", err)
	}
}

func TestEnterpriseIAM_SecurityPolicyStore_Caches60s_And_FailClosed(t *testing.T) {
	var hits atomic.Int32
	var failS2S atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/polo/internal/v1/security/policy" {
			hits.Add(1)
			if failS2S.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":"db down"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ip_allowlist_cidrs":        []string{"10.0.0.0/8"},
				"session_idle_minutes":      15,
				"session_absolute_minutes":  480,
				"require_mfa_for_approvals": true,
				"scim_enabled":              true,
				"oidc_group_role_map":       map[string]string{"bank-admins": "Admin"},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	oc := odoo.NewHTTPClient(odoo.ClientConfig{
		BaseURL:   srv.URL,
		S2SSecret: "0123456789abcdef0123456789abcdef0123456789abcdef",
	})
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	store := NewOdooSecurityPolicyStore(oc, nil)
	store.Now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	// 1. Concurrent reads hit Odoo S2S once and cache for 60s
	pol1, err := store.GetPolicy(context.Background(), 3)
	if err != nil || len(pol1.IPAllowlistCIDRs) != 1 || !pol1.RequireMFAForApprovals || pol1.SessionIdleMinutes != 15 {
		t.Fatalf("unexpected policy: %+v err=%v", pol1, err)
	}
	pol2, _ := store.GetPolicy(context.Background(), 3)
	if hits.Load() != 1 || pol2.OIDCGroupRoleMap["bank-admins"] != "Admin" {
		t.Fatalf("expected cached policy with 1 S2S hit, got hits=%d pol2=%+v", hits.Load(), pol2)
	}

	// 2. HIGH-3: When TTL expires and Odoo S2S fails (500), NEVER overwrite cache with an empty fail-open policy!
	// Must return last-known-good stale policy alongside error.
	clockMu.Lock()
	now = now.Add(2 * time.Minute)
	clockMu.Unlock()
	failS2S.Store(true)

	stalePol, staleErr := store.GetPolicy(context.Background(), 3)
	if staleErr == nil || stalePol == nil {
		t.Fatalf("HIGH-3: expected (stalePolicy, err) on expired S2S 500, got pol=%+v err=%v", stalePol, staleErr)
	}
	if !stalePol.RequireMFAForApprovals || len(stalePol.IPAllowlistCIDRs) != 1 {
		t.Fatalf("HIGH-3 VIOLATION: stale policy was weakened/emptied on S2S failure: %+v", stalePol)
	}

	// 3. HIGH-3: Uncached tenant on Odoo S2S 500 MUST return (nil, err) and NEVER cache empty fail-open policy!
	pol99, err99 := store.GetPolicy(context.Background(), 99)
	if err99 == nil || pol99 != nil {
		t.Fatalf("HIGH-3 VIOLATION: uncached tenant must fail closed with (nil, err), got pol=%+v err=%v", pol99, err99)
	}
	hitsBefore := hits.Load()
	pol99Again, err99Again := store.GetPolicy(context.Background(), 99)
	if err99Again == nil || pol99Again != nil || hits.Load() <= hitsBefore {
		t.Fatalf("HIGH-3 VIOLATION: S2S error must NEVER be cached as fail-open empty policy! hits=%d->%d pol=%+v err=%v", hitsBefore, hits.Load(), pol99Again, err99Again)
	}

	// 4. Recovery after S2S returns 200
	failS2S.Store(false)
	store.Invalidate(context.Background(), 3)
	recPol, recErr := store.GetPolicy(context.Background(), 3)
	if recErr != nil || recPol == nil || !recPol.SCIMEnabled {
		t.Fatalf("expected clean recovery after S2S 200, got pol=%+v err=%v", recPol, recErr)
	}
}
