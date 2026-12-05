package auth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/config"
)

func TestCanonical53PermissionsAndRoleNormalization(t *testing.T) {
	if len(CanonicalPermissions) != 53 {
		t.Fatalf("expected exactly 53 canonical permissions, got %d", len(CanonicalPermissions))
	}
	// Verify Read-only / Read-Only collision is resolved and NEVER holds audit-log:read or :write
	if NormalizeRoleName("Read-only") != "Read-Only" || NormalizeRoleName("readonly") != "Read-Only" {
		t.Fatalf("role alias normalization failed for Read-only")
	}
	for _, perm := range CanonicalRolePermissions["Read-Only"] {
		if perm == "audit-log:read" {
			t.Fatalf("SEC-06 violation: Read-Only must NEVER have audit-log:read")
		}
		if len(perm) > 6 && perm[len(perm)-6:] == ":write" {
			t.Fatalf("SEC-06 violation: Read-Only must NEVER have write permission %q", perm)
		}
	}
}

func TestSEC01_ValidateAPIKeyMintRequest(t *testing.T) {
	adminPerms := make(map[string]bool)
	for _, p := range CanonicalPermissions {
		adminPerms[p] = true
	}

	humanAdmin := &Actor{
		UserID:      "u-admin",
		Roles:       []string{"Admin"},
		Permissions: adminPerms,
		IsAdmin:     true,
		IsAPIKey:    false,
	}

	// 1. Human admin minting ['mcp', 'read', 'kam'] succeeds!
	scopes, err := ValidateAPIKeyMintRequest(humanAdmin, []string{"mcp", "read", "kam"})
	if err != nil {
		t.Fatalf("expected human admin to mint kam scope, got error: %v", err)
	}
	if len(scopes) != 3 {
		t.Fatalf("expected 3 normalized scopes, got %v", scopes)
	}

	// 2. API key actor attempting to mint another API key MUST be denied!
	apiKeyCaller := &Actor{
		UserID:      "apikey:123",
		Roles:       []string{"Admin"},
		Permissions: adminPerms,
		IsAdmin:     true,
		IsAPIKey:    true,
	}
	if _, err := ValidateAPIKeyMintRequest(apiKeyCaller, []string{"mcp", "read"}); err == nil {
		t.Fatalf("SEC-01 violation: API key caller was allowed to mint a key")
	}

	// 3. Non-admin human (e.g. Key Account Manager) MUST be denied!
	nonAdmin := &Actor{
		UserID:      "u-kam",
		Roles:       []string{"Key Account Manager"},
		Permissions: adminPerms,
		IsAdmin:     false,
		IsAPIKey:    false,
	}
	if _, err := ValidateAPIKeyMintRequest(nonAdmin, []string{"mcp", "read"}); err == nil {
		t.Fatalf("SEC-01 violation: non-admin user was allowed to mint an API key")
	}

	// 4. Scope-subset escalation: Admin whose permissions omit kam:write MUST be denied minting 'kam'!
	restrictedAdminPerms := map[string]bool{
		"mcp:read":           true,
		"opportunities:read": true,
	}
	restrictedAdmin := &Actor{
		UserID:      "u-restricted-admin",
		Roles:       []string{"Admin"},
		Permissions: restrictedAdminPerms,
		IsAdmin:     true,
		IsAPIKey:    false,
	}
	if _, err := ValidateAPIKeyMintRequest(restrictedAdmin, []string{"mcp", "read", "kam"}); err == nil {
		t.Fatalf("SEC-01 violation: admin lacking kam:write was allowed to escalate and mint 'kam'")
	}
	if _, err := ValidateAPIKeyMintRequest(restrictedAdmin, []string{"webhooks:write"}); err == nil {
		t.Fatalf("SEC-01 violation: admin lacking webhooks:write was allowed to mint webhooks:write")
	}
}

func TestAuthenticator_JWT_Demo_And_DevStub(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}

	demoSecret := "f9d8c7b6a5e4d3c2b1a09876543210fedcba9876543210abcdef1234567890ab"
	cfg := &config.Config{
		Environment:            "development",
		SSOAllowedEmailDomains: []string{"polo.io"},
		DemoMode:               true,
		DemoSessionSecret:      demoSecret,
	}
	authz := NewAuthenticator(cfg, NewStaticAPIKeyStore(), nil)
	authz.ClerkJWKS.AddStaticKey("kid-1", &privKey.PublicKey)

	// 1. Valid Clerk RS256 JWT with allowed domain & country scope
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"sub":               "user_123",
		"email":             "alice@polo.io",
		"name":              "Alice",
		"role":              "Sales Manager",
		"company_id":        float64(3),
		"allowed_countries": []string{"FR", "DE"},
		"exp":               time.Now().Add(time.Hour).Unix(),
	})
	tok.Header["kid"] = "kid-1"
	signed, err := tok.SignedString(privKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/opportunities", nil)
	req.Header.Set("Authorization", "Bearer "+signed)
	actor, err := authz.Authenticate(req)
	if err != nil {
		t.Fatalf("JWT auth failed: %v", err)
	}
	if actor.CompanyID != 3 || !actor.CanAccessCountry("FR") || actor.CanAccessCountry("US") {
		t.Fatalf("unexpected actor or country scope: %+v", actor)
	}

	// 2. Disallowed email domain rejected
	badDomainTok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"sub":   "user_999",
		"email": "mallory@evil.com",
		"exp":   time.Now().Add(time.Hour).Unix(),
	})
	badDomainTok.Header["kid"] = "kid-1"
	badSigned, _ := badDomainTok.SignedString(privKey)
	reqBad := httptest.NewRequest(http.MethodGet, "/api/v1/opportunities", nil)
	reqBad.Header.Set("Authorization", "Bearer "+badSigned)
	if _, err := authz.Authenticate(reqBad); err == nil {
		t.Fatalf("expected SSO_ALLOWED_EMAIL_DOMAINS rejection for evil.com")
	}

	// 3. Fail-closed Demo Bearer requires valid resume proof
	demoTok, resumeProof := SignDemoToken(demoSecret, 5, "demo-1", "Presales", time.Now().Add(time.Hour))
	reqNoResume := httptest.NewRequest(http.MethodGet, "/api/v1/opportunities", nil)
	reqNoResume.Header.Set("Authorization", "Bearer "+demoTok)
	if _, err := authz.Authenticate(reqNoResume); err == nil {
		t.Fatalf("expected demo token without X-Polo-Demo-Resume to be rejected")
	}

	reqWithResume := httptest.NewRequest(http.MethodGet, "/api/v1/opportunities", nil)
	reqWithResume.Header.Set("Authorization", "Bearer "+demoTok)
	reqWithResume.Header.Set("X-Polo-Demo-Resume", resumeProof)
	demoActor, err := authz.Authenticate(reqWithResume)
	if err != nil || demoActor.AuthMethod != "demo" || demoActor.CompanyID != 5 {
		t.Fatalf("expected valid demo auth, got actor=%+v err=%v", demoActor, err)
	}

	// 4. Dev stub rejected from non-loopback remote IP
	reqRemote := httptest.NewRequest(http.MethodGet, "/api/v1/opportunities", nil)
	reqRemote.RemoteAddr = "203.0.113.55:44321"
	reqRemote.Header.Set("X-Dev-User-Id", "attacker")
	if _, err := authz.Authenticate(reqRemote); err == nil {
		t.Fatalf("expected dev stub from non-loopback IP to be rejected")
	}

	// 5. Dev stub allowed from loopback in dev mode
	reqLoop := httptest.NewRequest(http.MethodGet, "/api/v1/opportunities", nil)
	reqLoop.RemoteAddr = "127.0.0.1:44321"
	reqLoop.Header.Set("X-Dev-User-Id", "local-dev")
	reqLoop.Header.Set("X-Dev-Role", "Read-only")
	loopActor, err := authz.Authenticate(reqLoop)
	if err != nil || !loopActor.HasRole("Read-Only") || loopActor.HasPermission("audit-log:read") {
		t.Fatalf("unexpected loopback dev stub actor: %+v err=%v", loopActor, err)
	}
}

type failingIdentityResolver struct {
	err error
}

func (f *failingIdentityResolver) ResolveUser(_ context.Context, _, _ string, _ int) (*Actor, error) {
	return nil, f.err
}

func TestAuthenticator_JWT_FailClosedOnIdentityResolverError(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}

	cfg := &config.Config{Environment: "production"}
	authz := NewAuthenticator(cfg, NewStaticAPIKeyStore(), &failingIdentityResolver{err: errors.New("odoo user suspended or unreachable")})
	authz.ClerkJWKS.AddStaticKey("kid-fail", &privKey.PublicKey)

	// Even with a cryptographically valid JWT claiming Admin role, a failing IdentityResolver MUST fail closed!
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"sub":        "user_revoked",
		"email":      "revoked@polo.io",
		"role":       "Admin",
		"company_id": float64(1),
		"exp":        time.Now().Add(time.Hour).Unix(),
	})
	tok.Header["kid"] = "kid-fail"
	signed, err := tok.SignedString(privKey)
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/opportunities", nil)
	req.Header.Set("Authorization", "Bearer "+signed)
	actor, err := authz.Authenticate(req)
	if err == nil || actor != nil {
		t.Fatalf("SEC-01 violation: expected fail-closed error when ResolveUser fails, got actor=%+v err=%v", actor, err)
	}

	// Also verify RequireAuth middleware responds 401 on ResolveUser error
	rec := httptest.NewRecorder()
	handler := authz.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 from RequireAuth on ResolveUser error, got %d", rec.Code)
	}
}
