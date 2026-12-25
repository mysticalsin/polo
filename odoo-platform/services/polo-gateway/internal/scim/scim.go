package scim

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/redis/go-redis/v9"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/auth"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/odoo"
)

const (
	ContentTypeSCIM        = "application/scim+json; charset=utf-8"
	SchemaUser             = "urn:ietf:params:scim:schemas:core:2.0:User"
	SchemaGroup            = "urn:ietf:params:scim:schemas:core:2.0:Group"
	SchemaListResponse     = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	SchemaPatchOp          = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	SchemaError            = "urn:ietf:params:scim:api:messages:2.0:Error"
	SchemaServiceProvider  = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
	SchemaDefinition       = "urn:ietf:params:scim:schemas:core:2.0:Schema"
)

var (
	// Matches RFC 7644 basic equality filters like: userName eq "alice@bank.eu"
	scimEqFilterRe = regexp.MustCompile(`(?i)^\s*([a-zA-Z0-9_.-]+)\s+eq\s+"([^"]*)"\s*$`)
	safeSCIMIDRe   = regexp.MustCompile(`^[a-zA-Z0-9_.:@-]{1,128}$`)
)

// Server implements an RFC 7643 / RFC 7644 SCIM 2.0 Provisioning Server mounted under /scim/v2.
type Server struct {
	Auth  *auth.Authenticator
	Odoo  odoo.Client
	Redis *redis.Client
}

// NewServer creates a wired SCIM 2.0 server backed by Odoo S2S and Auth instant revocation.
func NewServer(authenticator *auth.Authenticator, oc odoo.Client, rdb *redis.Client) *Server {
	return &Server{
		Auth:  authenticator,
		Odoo:  oc,
		Redis: rdb,
	}
}

// Routes returns a chi.Router configured with all RFC 7643/7644 SCIM 2.0 endpoints.
// Every endpoint is strictly protected by Bearer API key with "scim" or "admin" scope.
func (s *Server) Routes() chi.Router {
	r := chi.NewRouter()
	r.Use(s.requireSCIMAuth)

	r.Get("/ServiceProviderConfig", s.handleServiceProviderConfig)
	r.Get("/Schemas", s.handleSchemas)

	r.Get("/Users", s.handleListUsers)
	r.Post("/Users", s.handleCreateUser)
	r.Get("/Users/{id}", s.handleGetUser)
	r.Put("/Users/{id}", s.handleReplaceUser)
	r.Patch("/Users/{id}", s.handlePatchUser)
	r.Delete("/Users/{id}", s.handleDeleteUser)

	r.Get("/Groups", s.handleListGroups)
	return r
}

func (s *Server) requireSCIMAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.Auth == nil {
			writeSCIMError(w, http.StatusUnauthorized, "SCIM authenticator unavailable", "")
			return
		}
		actor, status, err := s.Auth.AuthenticateSCIMBearer(r)
		if err != nil {
			scimType := ""
			if status == http.StatusForbidden {
				scimType = "insufficientScope"
			}
			writeSCIMError(w, status, err.Error(), scimType)
			return
		}
		if s.Auth.PolicyProvider != nil && actor.CompanyID > 0 {
			pol, polErr := s.Auth.PolicyProvider.GetPolicy(r.Context(), actor.CompanyID)
			if polErr != nil && pol == nil {
				writeSCIMError(w, http.StatusServiceUnavailable, "unable to verify tenant SCIM policy", "")
				return
			}
			if pol != nil && !pol.SCIMEnabled {
				writeSCIMError(w, http.StatusForbidden, "SCIM 2.0 provisioning is disabled for this tenant", "scimDisabled")
				return
			}
		}
		next.ServeHTTP(w, r.WithContext(auth.WithActor(r.Context(), actor)))
	})
}

// ===== Discovery Endpoints =====

func (s *Server) handleServiceProviderConfig(w http.ResponseWriter, _ *http.Request) {
	writeSCIMJSON(w, http.StatusOK, map[string]any{
		"schemas": []string{SchemaServiceProvider},
		"documentationUri": "https://datatracker.ietf.org/doc/html/rfc7644",
		"patch": map[string]any{
			"supported": true,
		},
		"bulk": map[string]any{
			"supported":      false,
			"maxOperations":  0,
			"maxPayloadSize": 0,
		},
		"filter": map[string]any{
			"supported":  true,
			"maxResults": 200,
		},
		"changePassword": map[string]any{
			"supported": false,
		},
		"sort": map[string]any{
			"supported": false,
		},
		"etag": map[string]any{
			"supported": false,
		},
		"authenticationSchemes": []map[string]any{
			{
				"type":        "oauthbearertoken",
				"name":        "OAuth Bearer Token",
				"description": `Bearer API key with "scim" or "admin" scope`,
				"specUri":     "https://www.rfc-editor.org/info/rfc6750",
				"primary":     true,
			},
		},
		"meta": map[string]any{
			"resourceType": "ServiceProviderConfig",
			"location":     "/scim/v2/ServiceProviderConfig",
		},
	})
}

func (s *Server) handleSchemas(w http.ResponseWriter, _ *http.Request) {
	resources := []map[string]any{
		{
			"schemas":     []string{SchemaDefinition},
			"id":          SchemaUser,
			"name":        "User",
			"description": "Polo PreSales SCIM 2.0 User Account",
			"attributes": []map[string]any{
				{"name": "userName", "type": "string", "multiValued": false, "required": true, "caseExact": false, "mutability": "readWrite", "returned": "default", "uniqueness": "server"},
				{"name": "externalId", "type": "string", "multiValued": false, "required": false, "caseExact": true, "mutability": "readWrite", "returned": "default"},
				{"name": "displayName", "type": "string", "multiValued": false, "required": false, "mutability": "readWrite", "returned": "default"},
				{"name": "active", "type": "boolean", "multiValued": false, "required": false, "mutability": "readWrite", "returned": "default"},
				{"name": "name", "type": "complex", "multiValued": false, "required": false, "subAttributes": []map[string]any{
					{"name": "formatted", "type": "string"},
					{"name": "givenName", "type": "string"},
					{"name": "familyName", "type": "string"},
				}},
				{"name": "emails", "type": "complex", "multiValued": true, "required": false, "subAttributes": []map[string]any{
					{"name": "value", "type": "string"},
					{"name": "type", "type": "string"},
					{"name": "primary", "type": "boolean"},
				}},
				{"name": "roles", "type": "complex", "multiValued": true, "required": false},
			},
			"meta": map[string]any{"resourceType": "Schema", "location": "/scim/v2/Schemas/" + SchemaUser},
		},
		{
			"schemas":     []string{SchemaDefinition},
			"id":          SchemaGroup,
			"name":        "Group",
			"description": "Canonical Polo RBAC Role mapped to SCIM 2.0 Group",
			"attributes": []map[string]any{
				{"name": "displayName", "type": "string", "multiValued": false, "required": true, "mutability": "readOnly", "returned": "default"},
				{"name": "members", "type": "complex", "multiValued": true, "required": false, "mutability": "readOnly", "returned": "default"},
			},
			"meta": map[string]any{"resourceType": "Schema", "location": "/scim/v2/Schemas/" + SchemaGroup},
		},
	}
	writeSCIMJSON(w, http.StatusOK, map[string]any{
		"schemas":      []string{SchemaListResponse},
		"totalResults": len(resources),
		"startIndex":   1,
		"itemsPerPage": len(resources),
		"Resources":    resources,
	})
}

// ===== SCIM Users CRUD + PatchOp =====

type scimUserInput struct {
	Schemas     []string `json:"schemas"`
	ExternalID  string   `json:"externalId"`
	UserName    string   `json:"userName"`
	DisplayName string   `json:"displayName"`
	Active      *bool    `json:"active"`
	Name        *struct {
		Formatted  string `json:"formatted"`
		GivenName  string `json:"givenName"`
		FamilyName string `json:"familyName"`
	} `json:"name"`
	Emails []struct {
		Value   string `json:"value"`
		Type    string `json:"type"`
		Primary bool   `json:"primary"`
	} `json:"emails"`
	Roles []any `json:"roles"`
	Groups []any `json:"groups"`
}

func (u *scimUserInput) primaryEmail() string {
	for _, e := range u.Emails {
		if e.Primary && strings.TrimSpace(e.Value) != "" {
			return strings.TrimSpace(e.Value)
		}
	}
	for _, e := range u.Emails {
		if strings.TrimSpace(e.Value) != "" {
			return strings.TrimSpace(e.Value)
		}
	}
	if strings.Contains(u.UserName, "@") {
		return strings.TrimSpace(u.UserName)
	}
	return ""
}

func (u *scimUserInput) fullName() string {
	if strings.TrimSpace(u.DisplayName) != "" {
		return strings.TrimSpace(u.DisplayName)
	}
	if u.Name != nil {
		if strings.TrimSpace(u.Name.Formatted) != "" {
			return strings.TrimSpace(u.Name.Formatted)
		}
		joined := strings.TrimSpace(strings.TrimSpace(u.Name.GivenName) + " " + strings.TrimSpace(u.Name.FamilyName))
		if joined != "" {
			return joined
		}
	}
	return strings.TrimSpace(u.UserName)
}

func extractRoleStrings(items []any) []string {
	out := make([]string, 0, len(items))
	seen := make(map[string]struct{})
	add := func(raw string) {
		c := strings.TrimSpace(raw)
		if c == "" {
			return
		}
		norm := auth.NormalizeRoleName(c)
		if norm == "" {
			norm = c
		}
		if _, dup := seen[norm]; !dup {
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	for _, item := range items {
		switch tv := item.(type) {
		case string:
			add(tv)
		case map[string]any:
			if v, ok := tv["value"].(string); ok && strings.TrimSpace(v) != "" {
				add(v)
			} else if d, ok := tv["display"].(string); ok && strings.TrimSpace(d) != "" {
				add(d)
			}
		}
	}
	return out
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	if s.Odoo == nil {
		writeSCIMError(w, http.StatusServiceUnavailable, "Odoo provisioning backend unavailable", "")
		return
	}

	startIndex := scimQueryInt(r, "startIndex", 1, 1, 100000)
	count := scimQueryInt(r, "count", 50, 0, 200)
	rawFilter := strings.TrimSpace(r.URL.Query().Get("filter"))

	q := url.Values{}
	q.Set("company_id", strconv.Itoa(actor.CompanyID))
	q.Set("startIndex", strconv.Itoa(startIndex))
	q.Set("count", strconv.Itoa(count))
	if rawFilter != "" {
		q.Set("filter", rawFilter)
		if attr, val, ok := parseSCIMEqFilter(rawFilter); ok {
			switch strings.ToLower(attr) {
			case "username":
				q.Set("userName", val)
			case "externalid":
				q.Set("externalId", val)
			case "emails.value", "email":
				q.Set("email", val)
			}
		} else {
			writeSCIMError(w, http.StatusBadRequest, fmt.Sprintf("unsupported SCIM filter expression: %q", rawFilter), "invalidFilter")
			return
		}
	}

	var rawResp map[string]any
	status, err := s.Odoo.CallS2S(r.Context(), http.MethodGet, "/polo/internal/v1/scim/users?"+q.Encode(), actor.CompanyID, nil, &rawResp)
	if err != nil {
		writeSCIMOdooError(w, status, err)
		return
	}

	// Extract items flexibly from Resources, users, or data arrays.
	var rawItems []any
	for _, k := range []string{"Resources", "resources", "users", "data"} {
		if arr, ok := rawResp[k].([]any); ok {
			rawItems = arr
			break
		}
	}
	resources := make([]map[string]any, 0, len(rawItems))
	for _, item := range rawItems {
		if m, ok := item.(map[string]any); ok {
			resources = append(resources, normalizeSCIMUser(m))
		}
	}

	totalResults := len(resources)
	if tr, ok := anyToInt(rawResp["totalResults"]); ok && tr >= len(resources) {
		totalResults = tr
	} else if tr, ok := anyToInt(rawResp["total"]); ok && tr >= len(resources) {
		totalResults = tr
	}

	writeSCIMJSON(w, http.StatusOK, map[string]any{
		"schemas":      []string{SchemaListResponse},
		"totalResults": totalResults,
		"startIndex":   startIndex,
		"itemsPerPage": len(resources),
		"Resources":    resources,
	})
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	if s.Odoo == nil {
		writeSCIMError(w, http.StatusServiceUnavailable, "Odoo provisioning backend unavailable", "")
		return
	}
	var in scimUserInput
	if err := decodeSCIMJSON(w, r, &in); err != nil {
		writeSCIMError(w, http.StatusBadRequest, "malformed SCIM User payload: "+err.Error(), "invalidSyntax")
		return
	}
	userName := strings.TrimSpace(in.UserName)
	if userName == "" {
		writeSCIMError(w, http.StatusBadRequest, "userName is required", "invalidValue")
		return
	}
	active := true
	if in.Active != nil {
		active = *in.Active
	}
	roles := extractRoleStrings(append(in.Roles, in.Groups...))

	payload := map[string]any{
		"company_id":  actor.CompanyID,
		"userName":    userName,
		"login":       userName,
		"email":       in.primaryEmail(),
		"displayName": in.fullName(),
		"name":        in.fullName(),
		"externalId":  strings.TrimSpace(in.ExternalID),
		"active":      active,
		"roles":       roles,
	}

	var resp map[string]any
	status, err := s.Odoo.CallS2S(r.Context(), http.MethodPost, "/polo/internal/v1/scim/users", actor.CompanyID, payload, &resp)
	if err != nil {
		writeSCIMOdooError(w, status, err)
		return
	}

	user := normalizeSCIMUser(resp)
	if !active {
		s.revokeUserIdentifiers(r.Context(), actor.CompanyID, stringVal(user["id"]), resp, userName, in.ExternalID)
	} else {
		s.unrevokeUserIdentifiers(r.Context(), actor.CompanyID, stringVal(user["id"]), resp, userName, in.ExternalID)
	}

	if id := stringVal(user["id"]); id != "" {
		w.Header().Set("Location", "/scim/v2/Users/"+url.PathEscape(id))
	}
	writeSCIMJSON(w, http.StatusCreated, user)
}

func (s *Server) handleGetUser(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	userID := strings.TrimSpace(chi.URLParam(r, "id"))
	if !safeSCIMIDRe.MatchString(userID) {
		writeSCIMError(w, http.StatusBadRequest, "invalid SCIM user id", "invalidValue")
		return
	}
	if s.Odoo == nil {
		writeSCIMError(w, http.StatusServiceUnavailable, "Odoo provisioning backend unavailable", "")
		return
	}
	var resp map[string]any
	status, err := s.Odoo.CallS2S(r.Context(), http.MethodGet, "/polo/internal/v1/scim/users/"+url.PathEscape(userID), actor.CompanyID, nil, &resp)
	if err != nil {
		writeSCIMOdooError(w, status, err)
		return
	}
	writeSCIMJSON(w, http.StatusOK, normalizeSCIMUser(resp))
}

func (s *Server) handleReplaceUser(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	userID := strings.TrimSpace(chi.URLParam(r, "id"))
	if !safeSCIMIDRe.MatchString(userID) {
		writeSCIMError(w, http.StatusBadRequest, "invalid SCIM user id", "invalidValue")
		return
	}
	if s.Odoo == nil {
		writeSCIMError(w, http.StatusServiceUnavailable, "Odoo provisioning backend unavailable", "")
		return
	}
	var in scimUserInput
	if err := decodeSCIMJSON(w, r, &in); err != nil {
		writeSCIMError(w, http.StatusBadRequest, "malformed SCIM User payload: "+err.Error(), "invalidSyntax")
		return
	}
	if strings.TrimSpace(in.UserName) == "" {
		writeSCIMError(w, http.StatusBadRequest, "userName is required", "invalidValue")
		return
	}
	active := true
	if in.Active != nil {
		active = *in.Active
	}
	roles := extractRoleStrings(append(in.Roles, in.Groups...))
	payload := map[string]any{
		"company_id":  actor.CompanyID,
		"id":          userID,
		"userName":    strings.TrimSpace(in.UserName),
		"login":       strings.TrimSpace(in.UserName),
		"email":       in.primaryEmail(),
		"displayName": in.fullName(),
		"name":        in.fullName(),
		"externalId":  strings.TrimSpace(in.ExternalID),
		"active":      active,
		"roles":       roles,
	}

	var resp map[string]any
	status, err := s.Odoo.CallS2S(r.Context(), http.MethodPut, "/polo/internal/v1/scim/users/"+url.PathEscape(userID), actor.CompanyID, payload, &resp)
	if err != nil {
		writeSCIMOdooError(w, status, err)
		return
	}

	if !active {
		s.revokeUserIdentifiers(r.Context(), actor.CompanyID, userID, resp, in.UserName, in.ExternalID)
	} else {
		s.unrevokeUserIdentifiers(r.Context(), actor.CompanyID, userID, resp, in.UserName, in.ExternalID)
	}
	writeSCIMJSON(w, http.StatusOK, normalizeSCIMUser(resp))
}

type scimPatchOp struct {
	Schemas    []string             `json:"schemas"`
	Operations []scimPatchOperation `json:"Operations"`
}

type scimPatchOperation struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	Value any    `json:"value"`
}

func (s *Server) handlePatchUser(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	userID := strings.TrimSpace(chi.URLParam(r, "id"))
	if !safeSCIMIDRe.MatchString(userID) {
		writeSCIMError(w, http.StatusBadRequest, "invalid SCIM user id", "invalidValue")
		return
	}
	if s.Odoo == nil {
		writeSCIMError(w, http.StatusServiceUnavailable, "Odoo provisioning backend unavailable", "")
		return
	}

	var patch scimPatchOp
	if err := decodeSCIMJSON(w, r, &patch); err != nil {
		writeSCIMError(w, http.StatusBadRequest, "malformed SCIM PatchOp payload: "+err.Error(), "invalidSyntax")
		return
	}
	if len(patch.Operations) == 0 {
		writeSCIMError(w, http.StatusBadRequest, "PatchOp Operations array must be non-empty", "invalidValue")
		return
	}

	// Parse PatchOp operations deterministically (handles Okta/Entra explicit path AND pathless map values!)
	var activeVal *bool
	extracted := map[string]any{
		"company_id": actor.CompanyID,
		"id":         userID,
		"Operations": patch.Operations,
	}
	for _, op := range patch.Operations {
		verb := strings.ToLower(strings.TrimSpace(op.Op))
		if verb != "replace" && verb != "add" && verb != "remove" {
			writeSCIMError(w, http.StatusBadRequest, fmt.Sprintf("unsupported SCIM PatchOp verb: %q", op.Op), "invalidValue")
			return
		}
		path := strings.ToLower(strings.TrimSpace(op.Path))
		switch path {
		case "active":
			if verb == "remove" {
				f := false
				activeVal = &f
				extracted["active"] = false
			} else if b, ok := parseBoolValue(op.Value); ok {
				activeVal = &b
				extracted["active"] = b
			} else {
				writeSCIMError(w, http.StatusBadRequest, "active patch value must be boolean", "invalidValue")
				return
			}
		case "displayname":
			if s, ok := op.Value.(string); ok {
				extracted["displayName"] = strings.TrimSpace(s)
				extracted["name"] = strings.TrimSpace(s)
			}
		case "username":
			if s, ok := op.Value.(string); ok {
				extracted["userName"] = strings.TrimSpace(s)
				extracted["login"] = strings.TrimSpace(s)
			}
		case "externalid":
			if s, ok := op.Value.(string); ok {
				extracted["externalId"] = strings.TrimSpace(s)
			}
		case "roles", "groups":
			if arr, ok := op.Value.([]any); ok {
				extracted["roles"] = extractRoleStrings(arr)
			}
		case "":
			// RFC 7644 allows omitted path when value is a JSON object of attribute replacements
			if m, ok := op.Value.(map[string]any); ok {
				for k, v := range m {
					lk := strings.ToLower(strings.TrimSpace(k))
					switch lk {
					case "active":
						if b, ok := parseBoolValue(v); ok {
							activeVal = &b
							extracted["active"] = b
						}
					case "displayname":
						if s, ok := v.(string); ok {
							extracted["displayName"] = strings.TrimSpace(s)
							extracted["name"] = strings.TrimSpace(s)
						}
					case "username":
						if s, ok := v.(string); ok {
							extracted["userName"] = strings.TrimSpace(s)
							extracted["login"] = strings.TrimSpace(s)
						}
					case "externalid":
						if s, ok := v.(string); ok {
							extracted["externalId"] = strings.TrimSpace(s)
						}
					case "roles", "groups":
						if arr, ok := v.([]any); ok {
							extracted["roles"] = extractRoleStrings(arr)
						}
					}
				}
			}
		}
	}

	var resp map[string]any
	status, err := s.Odoo.CallS2S(r.Context(), http.MethodPatch, "/polo/internal/v1/scim/users/"+url.PathEscape(userID), actor.CompanyID, extracted, &resp)
	if err != nil {
		writeSCIMOdooError(w, status, err)
		return
	}

	// Instant Deprovisioning Invariant: active=false immediately revokes user in Redis + local cache!
	if activeVal != nil {
		if !*activeVal {
			s.revokeUserIdentifiers(r.Context(), actor.CompanyID, userID, resp)
		} else {
			s.unrevokeUserIdentifiers(r.Context(), actor.CompanyID, userID, resp)
		}
	} else if s.Auth != nil {
		// Role or attribute patch: invalidate identity cache so updated RBAC takes effect immediately
		if inv, ok := s.Auth.Identity.(interface{ Invalidate(context.Context, int) }); ok {
			inv.Invalidate(r.Context(), actor.CompanyID)
		}
	}

	user := normalizeSCIMUser(resp)
	if activeVal != nil {
		user["active"] = *activeVal
	}
	writeSCIMJSON(w, http.StatusOK, user)
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	actor, _ := auth.FromContext(r.Context())
	userID := strings.TrimSpace(chi.URLParam(r, "id"))
	if !safeSCIMIDRe.MatchString(userID) {
		writeSCIMError(w, http.StatusBadRequest, "invalid SCIM user id", "invalidValue")
		return
	}
	if s.Odoo == nil {
		writeSCIMError(w, http.StatusServiceUnavailable, "Odoo provisioning backend unavailable", "")
		return
	}

	var resp map[string]any
	status, err := s.Odoo.CallS2S(r.Context(), http.MethodDelete, "/polo/internal/v1/scim/users/"+url.PathEscape(userID), actor.CompanyID, map[string]any{
		"company_id": actor.CompanyID,
		"id":         userID,
	}, &resp)
	if err != nil {
		writeSCIMOdooError(w, status, err)
		return
	}

	// Instant Deprovisioning Invariant: immediately blacklist user in Redis + local cache!
	s.revokeUserIdentifiers(r.Context(), actor.CompanyID, userID, resp)
	w.WriteHeader(http.StatusNoContent)
}

// ===== SCIM Groups (Canonical 15 Polo RBAC Roles) =====

func (s *Server) handleListGroups(w http.ResponseWriter, r *http.Request) {
	startIndex := scimQueryInt(r, "startIndex", 1, 1, 100000)
	count := scimQueryInt(r, "count", 50, 0, 200)
	rawFilter := strings.TrimSpace(r.URL.Query().Get("filter"))

	var filterDisplayName string
	if rawFilter != "" {
		attr, val, ok := parseSCIMEqFilter(rawFilter)
		if !ok || !strings.EqualFold(attr, "displayName") {
			writeSCIMError(w, http.StatusBadRequest, fmt.Sprintf("unsupported SCIM Groups filter: %q", rawFilter), "invalidFilter")
			return
		}
		filterDisplayName = val
	}

	roleNames := make([]string, 0, len(auth.CanonicalRolePermissions))
	for roleName := range auth.CanonicalRolePermissions {
		roleNames = append(roleNames, roleName)
	}
	sort.Strings(roleNames)

	allGroups := make([]map[string]any, 0, len(roleNames))
	for _, roleName := range roleNames {
		if filterDisplayName != "" && !strings.EqualFold(roleName, filterDisplayName) {
			continue
		}
		gid := "polo-role-" + strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(roleName, " ", "-"), "_", "-"))
		allGroups = append(allGroups, map[string]any{
			"schemas":     []string{SchemaGroup},
			"id":          gid,
			"externalId":  gid,
			"displayName": roleName,
			"members":     []any{},
			"meta": map[string]any{
				"resourceType": "Group",
				"location":     "/scim/v2/Groups/" + gid,
			},
		})
	}

	total := len(allGroups)
	startOffset := startIndex - 1
	if startOffset < 0 {
		startOffset = 0
	}
	var page []map[string]any
	if startOffset >= total || count == 0 {
		page = []map[string]any{}
	} else {
		end := startOffset + count
		if end > total {
			end = total
		}
		page = allGroups[startOffset:end]
	}

	writeSCIMJSON(w, http.StatusOK, map[string]any{
		"schemas":      []string{SchemaListResponse},
		"totalResults": total,
		"startIndex":   startIndex,
		"itemsPerPage": len(page),
		"Resources":    page,
	})
}

// ===== Instant Revocation & Normalization Helpers =====

func (s *Server) collectUserIdentifiers(pathID string, odooResp map[string]any, extra ...string) []string {
	refs := make([]string, 0, 8)
	add := func(v string) {
		c := strings.TrimSpace(v)
		if c != "" && c != "0" {
			refs = append(refs, c)
		}
	}
	add(pathID)
	for _, e := range extra {
		add(e)
	}
	if odooResp != nil {
		for _, k := range []string{"id", "user_id", "userId", "legacy_uuid", "legacyUuid", "externalId", "external_id", "userName", "login", "email", "clerk_user_id"} {
			if raw, ok := odooResp[k]; ok && raw != nil {
				add(stringVal(raw))
			}
		}
		if emails, ok := odooResp["emails"].([]any); ok {
			for _, item := range emails {
				if em, ok := item.(map[string]any); ok {
					add(stringVal(em["value"]))
				}
			}
		}
	}
	return refs
}

func (s *Server) revokeUserIdentifiers(ctx context.Context, companyID int, pathID string, odooResp map[string]any, extra ...string) {
	refs := s.collectUserIdentifiers(pathID, odooResp, extra...)
	if s.Auth != nil {
		_ = s.Auth.RevokeUser(ctx, companyID, refs...)
	} else if s.Redis != nil {
		for _, ref := range refs {
			_ = s.Redis.Set(ctx, fmt.Sprintf("tenant:%d:revoked_user:%s", companyID, strings.ToLower(ref)), "1", 0).Err()
		}
	}
}

func (s *Server) unrevokeUserIdentifiers(ctx context.Context, companyID int, pathID string, odooResp map[string]any, extra ...string) {
	refs := s.collectUserIdentifiers(pathID, odooResp, extra...)
	if s.Auth != nil {
		_ = s.Auth.UnrevokeUser(ctx, companyID, refs...)
	}
}

func normalizeSCIMUser(raw map[string]any) map[string]any {
	if raw == nil {
		raw = map[string]any{}
	}
	id := firstString(raw, "id", "legacy_uuid", "user_id")
	userName := firstString(raw, "userName", "login", "email")
	displayName := firstString(raw, "displayName", "name", "userName", "login")
	externalID := firstString(raw, "externalId", "external_id", "clerk_user_id")
	active := true
	if b, ok := parseBoolValue(raw["active"]); ok {
		active = b
	}

	var emails any
	if rawEmails, ok := raw["emails"].([]any); ok && len(rawEmails) > 0 {
		emails = rawEmails
	} else if email := firstString(raw, "email", "login", "userName"); email != "" {
		emails = []map[string]any{
			{"value": email, "type": "work", "primary": true},
		}
	} else {
		emails = []any{}
	}

	var nameObj any
	if existing, ok := raw["name"].(map[string]any); ok {
		nameObj = existing
	} else {
		nameObj = map[string]any{"formatted": displayName}
	}

	rolesOut := []any{}
	if rawRoles, ok := raw["roles"].([]any); ok {
		rolesOut = rawRoles
	}

	out := map[string]any{
		"schemas":     []string{SchemaUser},
		"id":          id,
		"userName":    userName,
		"displayName": displayName,
		"name":        nameObj,
		"emails":      emails,
		"active":      active,
		"roles":       rolesOut,
		"meta": map[string]any{
			"resourceType": "User",
			"location":     "/scim/v2/Users/" + url.PathEscape(id),
		},
	}
	if externalID != "" {
		out["externalId"] = externalID
	}
	return out
}

func parseSCIMEqFilter(filter string) (attr, val string, ok bool) {
	m := scimEqFilterRe.FindStringSubmatch(filter)
	if len(m) != 3 {
		return "", "", false
	}
	return m[1], m[2], true
}

func scimQueryInt(r *http.Request, name string, def, minVal, maxVal int) int {
	raw := strings.TrimSpace(r.URL.Query().Get(name))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		return def
	}
	if n < minVal {
		return minVal
	}
	if n > maxVal {
		return maxVal
	}
	return n
}

func decodeSCIMJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil {
		return fmt.Errorf("empty body")
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20))
	return dec.Decode(dst)
}

func writeSCIMJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", ContentTypeSCIM)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeSCIMError(w http.ResponseWriter, status int, detail, scimType string) {
	body := map[string]any{
		"schemas": []string{SchemaError},
		"status":  strconv.Itoa(status),
		"detail":  detail,
	}
	if scimType != "" {
		body["scimType"] = scimType
	}
	writeSCIMJSON(w, status, body)
}

func writeSCIMOdooError(w http.ResponseWriter, status int, err error) {
	if status < 400 || status >= 600 {
		status = http.StatusBadGateway
	}
	scimType := ""
	switch status {
	case http.StatusConflict:
		scimType = "uniqueness"
	case http.StatusBadRequest:
		scimType = "invalidValue"
	}
	writeSCIMError(w, status, err.Error(), scimType)
}

func stringVal(v any) string {
	switch tv := v.(type) {
	case string:
		return strings.TrimSpace(tv)
	case int:
		return strconv.Itoa(tv)
	case int64:
		return strconv.FormatInt(tv, 10)
	case float64:
		return strconv.FormatInt(int64(tv), 10)
	case json.Number:
		return tv.String()
	default:
		return ""
	}
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s := stringVal(m[k]); s != "" {
			return s
		}
	}
	return ""
}

func anyToInt(v any) (int, bool) {
	switch tv := v.(type) {
	case int:
		return tv, true
	case int64:
		return int(tv), true
	case float64:
		return int(tv), true
	case json.Number:
		i, err := tv.Int64()
		return int(i), err == nil
	default:
		return 0, false
	}
}

func parseBoolValue(v any) (bool, bool) {
	switch tv := v.(type) {
	case bool:
		return tv, true
	case string:
		b, err := strconv.ParseBool(strings.TrimSpace(tv))
		return b, err == nil
	default:
		return false, false
	}
}
