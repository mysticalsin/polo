package scim

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/auth"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/config"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/odoo"
)

type spyIdentityResolver struct {
	mu           sync.Mutex
	invalidated  int
	actorsByUser map[string]*auth.Actor
}

func (s *spyIdentityResolver) ResolveUser(_ context.Context, _, email string, companyID int) (*auth.Actor, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a, ok := s.actorsByUser[email]; ok {
		cp := *a
		return &cp, nil
	}
	return &auth.Actor{UserID: "u-default", OdooUID: 99, Email: email, CompanyID: companyID}, nil
}

func (s *spyIdentityResolver) Invalidate(_ context.Context, _ int) {
	s.mu.Lock()
	s.invalidated++
	s.mu.Unlock()
}

func TestSCIMServer_Auth_Endpoints_And_InstantDeprovisioning(t *testing.T) {
	const s2sSecret = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"

	var mu sync.Mutex
	users := map[string]map[string]any{
		"42": {
			"id":          "42",
			"user_id":     42,
			"legacy_uuid": "banker-uuid-42",
			"userName":    "claire@bank.eu",
			"displayName": "Claire Moreau",
			"active":      true,
			"roles":       []string{"Presales"},
		},
	}
	var lastFilterUserName string
	var patchCalled, deleteCalled bool

	mockOdoo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/polo/internal/v1/scim/users":
			lastFilterUserName = r.URL.Query().Get("userName")
			list := make([]map[string]any, 0, len(users))
			for _, u := range users {
				if lastFilterUserName != "" && !strings.EqualFold(u["userName"].(string), lastFilterUserName) {
					continue
				}
				list = append(list, u)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"totalResults": len(list),
				"Resources":    list,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/polo/internal/v1/scim/users":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			u := map[string]any{
				"id":          "43",
				"user_id":     43,
				"legacy_uuid": "banker-uuid-43",
				"userName":    body["userName"],
				"displayName": body["displayName"],
				"externalId":  body["externalId"],
				"active":      body["active"],
				"roles":       body["roles"],
			}
			users["43"] = u
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(u)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/polo/internal/v1/scim/users/"):
			id := strings.TrimPrefix(r.URL.Path, "/polo/internal/v1/scim/users/")
			u, ok := users[id]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"error": "user not found"})
				return
			}
			_ = json.NewEncoder(w).Encode(u)
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/polo/internal/v1/scim/users/"):
			id := strings.TrimPrefix(r.URL.Path, "/polo/internal/v1/scim/users/")
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			u := users[id]
			if u == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			u["userName"] = body["userName"]
			u["displayName"] = body["displayName"]
			u["active"] = body["active"]
			_ = json.NewEncoder(w).Encode(u)
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/polo/internal/v1/scim/users/"):
			id := strings.TrimPrefix(r.URL.Path, "/polo/internal/v1/scim/users/")
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			u := users[id]
			if u == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			patchCalled = true
			if act, ok := body["active"].(bool); ok {
				u["active"] = act
			}
			if dn, ok := body["displayName"].(string); ok && dn != "" {
				u["displayName"] = dn
			}
			_ = json.NewEncoder(w).Encode(u)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/polo/internal/v1/scim/users/"):
			id := strings.TrimPrefix(r.URL.Path, "/polo/internal/v1/scim/users/")
			u := users[id]
			if u == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			deleteCalled = true
			delete(users, id)
			_ = json.NewEncoder(w).Encode(u)
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockOdoo.Close()

	cfg := &config.Config{Environment: "development", PoloS2SSecret: s2sSecret}
	oc := odoo.NewHTTPClient(odoo.ClientConfig{BaseURL: mockOdoo.URL, S2SSecret: s2sSecret})
	keys := auth.NewStaticAPIKeyStore()
	scimKey := "polo_scim_key_0000000000000000000001"
	adminKey := "polo_admin_key_000000000000000000002"
	readOnlyKey := "polo_ro_key_000000000000000000000003"
	keys.Register(scimKey, auth.APIKeyInfo{ID: "k-scim", CompanyID: 7, CompanyUUID: "tenant-7", Scopes: []string{"scim"}})
	keys.Register(adminKey, auth.APIKeyInfo{ID: "k-admin", CompanyID: 7, CompanyUUID: "tenant-7", Scopes: []string{"admin"}})
	keys.Register(readOnlyKey, auth.APIKeyInfo{ID: "k-ro", CompanyID: 7, CompanyUUID: "tenant-7", Scopes: []string{"accounts:read"}})

	spyID := &spyIdentityResolver{}
	authenticator := auth.NewAuthenticator(cfg, keys, spyID)
	scimSrv := NewServer(authenticator, oc, nil)

	root := chi.NewRouter()
	root.Mount("/scim/v2", scimSrv.Routes())
	// Authenticated application route to verify instant deprovisioning rejection!
	root.With(authenticator.RequireAuth).Get("/api/v1/ping", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	ts := httptest.NewServer(root)
	defer ts.Close()

	doSCIM := func(method, path, bearer, body string) *http.Response {
		t.Helper()
		var rdr *bytes.Reader
		if body != "" {
			rdr = bytes.NewReader([]byte(body))
		} else {
			rdr = bytes.NewReader(nil)
		}
		req, _ := http.NewRequest(method, ts.URL+path, rdr)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/scim+json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		return resp
	}

	// 1. NEVER public: missing Bearer -> 401; wrong scope -> 403; "scim" & "admin" scopes -> 200!
	rUnauth := doSCIM(http.MethodGet, "/scim/v2/ServiceProviderConfig", "", "")
	_ = rUnauth.Body.Close()
	if rUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("SCIM endpoint MUST NOT be public: expected 401, got %d", rUnauth.StatusCode)
	}
	rForbidden := doSCIM(http.MethodGet, "/scim/v2/ServiceProviderConfig", readOnlyKey, "")
	_ = rForbidden.Body.Close()
	if rForbidden.StatusCode != http.StatusForbidden {
		t.Fatalf("SCIM key without scim/admin scope expected 403, got %d", rForbidden.StatusCode)
	}
	rSPC := doSCIM(http.MethodGet, "/scim/v2/ServiceProviderConfig", scimKey, "")
	var spc map[string]any
	_ = json.NewDecoder(rSPC.Body).Decode(&spc)
	_ = rSPC.Body.Close()
	if rSPC.StatusCode != http.StatusOK || !strings.Contains(rSPC.Header.Get("Content-Type"), "application/scim+json") {
		t.Fatalf("ServiceProviderConfig failed: status=%d ct=%s", rSPC.StatusCode, rSPC.Header.Get("Content-Type"))
	}

	// 2. GET /scim/v2/Schemas & GET /scim/v2/Groups (all 15 canonical Polo RBAC roles!)
	rSchemas := doSCIM(http.MethodGet, "/scim/v2/Schemas", adminKey, "")
	var schemasOut map[string]any
	_ = json.NewDecoder(rSchemas.Body).Decode(&schemasOut)
	_ = rSchemas.Body.Close()
	if rSchemas.StatusCode != http.StatusOK || schemasOut["totalResults"].(float64) < 2 {
		t.Fatalf("Schemas failed: %d %+v", rSchemas.StatusCode, schemasOut)
	}

	rGroups := doSCIM(http.MethodGet, "/scim/v2/Groups", scimKey, "")
	var groupsOut map[string]any
	_ = json.NewDecoder(rGroups.Body).Decode(&groupsOut)
	_ = rGroups.Body.Close()
	if rGroups.StatusCode != http.StatusOK || int(groupsOut["totalResults"].(float64)) != len(auth.CanonicalRolePermissions) {
		t.Fatalf("Groups expected %d canonical roles, got status=%d body=%+v", len(auth.CanonicalRolePermissions), rGroups.StatusCode, groupsOut)
	}

	// 3. GET /scim/v2/Users with RFC 7644 filter=userName eq "claire@bank.eu"
	rList := doSCIM(http.MethodGet, `/scim/v2/Users?filter=`+url.QueryEscape(`userName eq "claire@bank.eu"`)+`&startIndex=1&count=10`, scimKey, "")
	var listOut map[string]any
	_ = json.NewDecoder(rList.Body).Decode(&listOut)
	_ = rList.Body.Close()
	if rList.StatusCode != http.StatusOK || listOut["totalResults"].(float64) != 1 || lastFilterUserName != "claire@bank.eu" {
		t.Fatalf("filtered Users list failed: status=%d filter=%q body=%+v", rList.StatusCode, lastFilterUserName, listOut)
	}

	// 4. POST /scim/v2/Users -> 201 Created + GET + PUT
	rCreate := doSCIM(http.MethodPost, "/scim/v2/Users", scimKey, `{
		"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],
		"externalId":"okta-u-43",
		"userName":"lucas@bank.eu",
		"displayName":"Lucas Bernard",
		"active":true,
		"emails":[{"value":"lucas@bank.eu","primary":true}],
		"roles":[{"value":"Key Account Manager"}]
	}`)
	var created map[string]any
	_ = json.NewDecoder(rCreate.Body).Decode(&created)
	_ = rCreate.Body.Close()
	if rCreate.StatusCode != http.StatusCreated || created["id"] != "43" || rCreate.Header.Get("Location") != "/scim/v2/Users/43" {
		t.Fatalf("POST /scim/v2/Users failed: status=%d loc=%q body=%+v", rCreate.StatusCode, rCreate.Header.Get("Location"), created)
	}

	rGet := doSCIM(http.MethodGet, "/scim/v2/Users/43", scimKey, "")
	_ = rGet.Body.Close()
	if rGet.StatusCode != http.StatusOK {
		t.Fatalf("GET /scim/v2/Users/43 expected 200, got %d", rGet.StatusCode)
	}

	rPut := doSCIM(http.MethodPut, "/scim/v2/Users/43", scimKey, `{"userName":"lucas@bank.eu","displayName":"Lucas B.","active":true}`)
	_ = rPut.Body.Close()
	if rPut.StatusCode != http.StatusOK {
		t.Fatalf("PUT /scim/v2/Users/43 expected 200, got %d", rPut.StatusCode)
	}

	// 5. INSTANT DEPROVISIONING INVARIANT via PATCH active=false!
	// Banker 42 works BEFORE patch...
	pingBanker := func(uid string) *http.Response {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/ping", nil)
		req.Header.Set("X-Dev-User-Id", uid)
		req.Header.Set("X-Dev-Odoo-Uid", uid)
		req.Header.Set("X-Dev-Company-Id", "7")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("ping failed: %v", err)
		}
		return resp
	}
	rBefore := pingBanker("42")
	_ = rBefore.Body.Close()
	if rBefore.StatusCode != http.StatusOK {
		t.Fatalf("expected banker 42 active before SCIM patch, got %d", rBefore.StatusCode)
	}

	// SCIM PATCH active=false -> immediately calls Odoo S2S + writes revocation + invalidates auth cache!
	rPatch := doSCIM(http.MethodPatch, "/scim/v2/Users/42", scimKey, `{
		"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations":[{"op":"replace","path":"active","value":false}]
	}`)
	var patched map[string]any
	_ = json.NewDecoder(rPatch.Body).Decode(&patched)
	_ = rPatch.Body.Close()
	if rPatch.StatusCode != http.StatusOK || patched["active"] != false || !patchCalled {
		t.Fatalf("PATCH active=false failed: status=%d patchCalled=%v body=%+v", rPatch.StatusCode, patchCalled, patched)
	}

	// Very next request from banker 42 MUST be rejected with 401 user_deprovisioned!
	rAfterPatch := pingBanker("42")
	var errAfter map[string]any
	_ = json.NewDecoder(rAfterPatch.Body).Decode(&errAfter)
	_ = rAfterPatch.Body.Close()
	if rAfterPatch.StatusCode != http.StatusUnauthorized || errAfter["error"] != "user_deprovisioned" {
		t.Fatalf("INSTANT DEPROVISIONING VIOLATION: expected 401 user_deprovisioned after PATCH active=false, got %d %+v", rAfterPatch.StatusCode, errAfter)
	}

	spyID.mu.Lock()
	invCount := spyID.invalidated
	spyID.mu.Unlock()
	if invCount == 0 {
		t.Fatalf("expected identity cache Invalidate() called on SCIM deprovisioning")
	}

	// 6. INSTANT DEPROVISIONING INVARIANT via DELETE /scim/v2/Users/43!
	rBeforeDel := pingBanker("43")
	_ = rBeforeDel.Body.Close()
	if rBeforeDel.StatusCode != http.StatusOK {
		t.Fatalf("expected banker 43 active before DELETE, got %d", rBeforeDel.StatusCode)
	}
	rDel := doSCIM(http.MethodDelete, "/scim/v2/Users/43", scimKey, "")
	_ = rDel.Body.Close()
	if rDel.StatusCode != http.StatusNoContent || !deleteCalled {
		t.Fatalf("DELETE /scim/v2/Users/43 expected 204, got %d deleteCalled=%v", rDel.StatusCode, deleteCalled)
	}
	rAfterDel := pingBanker("43")
	var errAfterDel map[string]any
	_ = json.NewDecoder(rAfterDel.Body).Decode(&errAfterDel)
	_ = rAfterDel.Body.Close()
	if rAfterDel.StatusCode != http.StatusUnauthorized || errAfterDel["error"] != "user_deprovisioned" {
		t.Fatalf("INSTANT DEPROVISIONING VIOLATION: expected 401 user_deprovisioned after DELETE, got %d %+v", rAfterDel.StatusCode, errAfterDel)
	}
}

func TestSCIMServer_EnforcesSCIMEnabledPolicyGate(t *testing.T) {
	const s2sSecret = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
	cfg := &config.Config{Environment: "development", PoloS2SSecret: s2sSecret}
	keys := auth.NewStaticAPIKeyStore()
	scimKey := "polo_scim_key_0000000000000000000099"
	keys.Register(scimKey, auth.APIKeyInfo{ID: "k-scim-gate", CompanyID: 7, CompanyUUID: "tenant-7", Scopes: []string{"scim"}})

	polStore := auth.NewOdooSecurityPolicyStore(nil, nil)
	polStore.SetStaticPolicy(7, &auth.SecurityPolicy{
		CompanyID:   7,
		SCIMEnabled: false,
	}, 0)

	authenticator := auth.NewAuthenticator(cfg, keys, nil)
	authenticator.ConfigureEnterpriseIAM(nil, polStore)
	scimSrv := NewServer(authenticator, nil, nil)

	root := chi.NewRouter()
	root.Mount("/scim/v2", scimSrv.Routes())
	ts := httptest.NewServer(root)
	defer ts.Close()

	// MEDIUM-1: When scim_enabled=false, SCIM endpoints MUST return RFC 7644 403 scimDisabled!
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/scim/v2/ServiceProviderConfig", nil)
	req.Header.Set("Authorization", "Bearer "+scimKey)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("SCIM disabled request failed: %v", err)
	}
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || body["scimType"] != "scimDisabled" {
		t.Fatalf("MEDIUM-1 VIOLATION: expected 403 scimDisabled when scim_enabled=false, got %d %+v", resp.StatusCode, body)
	}

	// Enabling scim_enabled=true allows authorized SCIM calls
	polStore.SetStaticPolicy(7, &auth.SecurityPolicy{
		CompanyID:   7,
		SCIMEnabled: true,
	}, 0)
	req2, _ := http.NewRequest(http.MethodGet, ts.URL+"/scim/v2/ServiceProviderConfig", nil)
	req2.Header.Set("Authorization", "Bearer "+scimKey)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("SCIM enabled request failed: %v", err)
	}
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 when scim_enabled=true, got %d", resp2.StatusCode)
	}
}
