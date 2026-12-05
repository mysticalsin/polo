package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/auth"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/config"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/metrics"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/odoo"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/ratelimit"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/serum"
)

const (
	MaxSessions     = 500
	SessionTTL      = 2 * time.Hour
	ProtocolVersion = "2025-06-18"
)

type mcpSession struct {
	ID         string
	KeyID      string
	CompanyID  int
	CreatedAt  time.Time
	LastActive time.Time
	SSE        bool
	EventCh    chan []byte
}

// Server serves the complete 34-Tool MCP Server over Streamable HTTP (/mcp)
// and legacy HTTP+SSE (/mcp/sse + /mcp/messages), with dual 60/min + 600/hr rate limiting
// and live fail-closed SERUM policy enforcement.
type Server struct {
	Config      *config.Config
	Auth        *auth.Authenticator
	Limiter     *ratelimit.Limiter
	Serum       *serum.Evaluator
	Odoo        odoo.Client
	Redis       *redis.Client
	Metrics     *metrics.Registry
	PerMinLimit int
	PerHrLimit  int

	toolsList         []*ToolDefinition
	toolsMap          map[string]*ToolDefinition
	cachedToolsResult json.RawMessage

	mu       sync.RWMutex
	sessions map[string]*mcpSession
}

// NewServer creates a fully wired 34-tool MCP server.
func NewServer(
	cfg *config.Config,
	authenticator *auth.Authenticator,
	limiter *ratelimit.Limiter,
	serumEval *serum.Evaluator,
	deps ToolDependencies,
	redisClient *redis.Client,
	reg *metrics.Registry,
) *Server {
	if deps.PoloS2SSecret == "" && cfg != nil {
		deps.PoloS2SSecret = cfg.PoloS2SSecret
	}
	list, byName := BuildRegistry(deps)
	items := make([]map[string]any, 0, len(list))
	for _, t := range list {
		items = append(items, map[string]any{
			"name":        t.Name,
			"description": t.Description,
			"inputSchema": t.InputSchema,
			"annotations": map[string]any{
				"scope": t.Scope,
			},
		})
	}
	cachedTools, _ := json.Marshal(map[string]any{"tools": items})

	return &Server{
		Config:            cfg,
		Auth:              authenticator,
		Limiter:           limiter,
		Serum:             serumEval,
		Odoo:              deps.Odoo,
		Redis:             redisClient,
		Metrics:           reg,
		PerMinLimit:       ratelimit.MCPPerMinuteLimit,
		PerHrLimit:        ratelimit.MCPPerHourLimit,
		toolsList:         list,
		toolsMap:          byName,
		cachedToolsResult: cachedTools,
		sessions:          make(map[string]*mcpSession),
	}
}

// Handler builds the HTTP router for the standalone :4001 MCP listener.
func (s *Server) Handler() http.Handler {
	r := chi.NewRouter()
	s.MountRoutes(r)
	return r
}

// MountRoutes attaches MCP discovery, health, Streamable HTTP, and legacy SSE endpoints.
func (s *Server) MountRoutes(r chi.Router) {
	r.Get("/health", s.handleHealth)
	r.Get("/.well-known/mcp", s.handleWellKnown)

	r.HandleFunc("/mcp", s.handleStreamable)
	r.Get("/mcp/sse", s.handleLegacySSE)
	r.Post("/mcp/messages", s.handleLegacyMessages)
}

// ToolCount returns the exact registered tool count (34).
func (s *Server) ToolCount() int { return len(s.toolsList) }

// SweepExpiredSessions evicts idle sessions older than SessionTTL.
func (s *Server) SweepExpiredSessions() int {
	cutoff := time.Now().Add(-SessionTTL)
	s.mu.Lock()
	defer s.mu.Unlock()
	evicted := 0
	for id, sess := range s.sessions {
		if sess.LastActive.Before(cutoff) {
			if sess.EventCh != nil {
				close(sess.EventCh)
			}
			delete(s.sessions, id)
			evicted++
		}
	}
	return evicted
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	odooOK := true
	if s.Odoo != nil {
		if err := s.Odoo.Ping(ctx); err != nil {
			odooOK = false
		}
	}
	redisOK := true
	if s.Redis != nil {
		if err := s.Redis.Ping(ctx).Err(); err != nil {
			redisOK = false
		}
	} else if s.Config != nil && s.Config.IsProduction() {
		redisOK = false
	}

	ok := odooOK && (redisOK || s.Config == nil || !s.Config.IsProduction())
	status := http.StatusOK
	if !ok {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, map[string]any{
		"ok":    ok,
		"name":  "polo-mcp",
		"tools": len(s.toolsList),
		"odoo":  boolStatus(odooOK),
		"redis": boolStatus(redisOK),
	})
}

func (s *Server) handleWellKnown(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"name":            "Polo PreSales",
		"version":         "2.0.0",
		"protocolVersion": ProtocolVersion,
		"transport":       "streamable-http",
		"capabilities": map[string]any{
			"tools": map[string]any{"listChanged": false},
		},
		"endpoints": map[string]any{
			"mcp":            "/mcp",
			"legacySse":      "/mcp/sse",
			"legacyMessages": "/mcp/messages",
		},
		"legacy": map[string]any{
			"transport":  "http+sse",
			"deprecated": true,
		},
	})
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id"`
	Result  any       `json:"result,omitempty"`
	Error   *rpcError `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func (s *Server) authenticateAndRateLimit(w http.ResponseWriter, r *http.Request) (*auth.Actor, bool) {
	actor, err := s.Auth.Authenticate(r)
	if err != nil {
		writeJSONRPCError(w, http.StatusUnauthorized, nil, -32001, "Unauthorized: "+err.Error())
		return nil, false
	}
	if actor.IsAPIKey && !actor.APIKeyScopes["mcp"] {
		writeJSONRPCError(w, http.StatusForbidden, nil, -32003, "API key lacks required 'mcp' scope")
		return nil, false
	}

	if s.Limiter != nil {
		rlKey := actor.APIKeyHash
		if rlKey == "" {
			rlKey = auth.HashAPIKey(fmt.Sprintf("%d:%s", actor.CompanyID, actor.UserID))
		}
		res, rlErr := s.Limiter.CheckMCPWithLimits(r.Context(), rlKey, s.PerMinLimit, s.PerHrLimit)
		if ratelimit.WriteRateLimitResponse(w, res, rlErr) {
			return nil, false
		}
	}
	return actor, true
}

func (s *Server) handleStreamable(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.authenticateAndRateLimit(w, r)
	if !ok {
		return
	}

	sessionID := strings.TrimSpace(r.Header.Get("Mcp-Session-Id"))
	actorKeyID := actorKeyIdentifier(actor)

	switch r.Method {
	case http.MethodDelete:
		if sessionID == "" {
			writeJSONRPCError(w, http.StatusBadRequest, nil, -32000, "Missing Mcp-Session-Id header")
			return
		}
		s.mu.Lock()
		sess, exists := s.sessions[sessionID]
		if !exists {
			s.mu.Unlock()
			writeJSONRPCError(w, http.StatusNotFound, nil, -32000, "Session not found")
			return
		}
		if sess.KeyID != actorKeyID {
			s.mu.Unlock()
			writeJSONRPCError(w, http.StatusForbidden, nil, -32003, "Session belongs to a different API key")
			return
		}
		delete(s.sessions, sessionID)
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return

	case http.MethodGet:
		if sessionID == "" {
			writeJSONRPCError(w, http.StatusBadRequest, nil, -32000, "Missing Mcp-Session-Id header")
			return
		}
		sess, status, msg := s.lookupSession(sessionID, actorKeyID)
		if sess == nil {
			writeJSONRPCError(w, status, nil, -32000, msg)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Mcp-Session-Id", sessionID)
		flusher, _ := w.(http.Flusher)
		_, _ = fmt.Fprintf(w, ": mcp stream ready\n\n")
		if flusher != nil {
			flusher.Flush()
		}
		<-r.Context().Done()
		return

	case http.MethodPost:
		body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			writeJSONRPCError(w, http.StatusBadRequest, nil, -32700, "Failed to read request body")
			return
		}
		var req rpcRequest
		if err := json.Unmarshal(body, &req); err != nil {
			writeJSONRPCError(w, http.StatusBadRequest, nil, -32700, "Parse error: invalid JSON-RPC payload")
			return
		}

		// Session pinning & initialization flow
		if sessionID != "" {
			sess, status, msg := s.lookupSession(sessionID, actorKeyID)
			if sess == nil {
				writeJSONRPCError(w, status, req.ID, -32000, msg)
				return
			}
		} else if req.Method == "initialize" {
			newSess, err := s.createSession(actorKeyID, actor.CompanyID, false)
			if err != nil {
				writeJSONRPCError(w, http.StatusServiceUnavailable, req.ID, -32000, err.Error())
				return
			}
			sessionID = newSess.ID
			w.Header().Set("Mcp-Session-Id", sessionID)
		}

		if req.Method == "notifications/initialized" {
			w.WriteHeader(http.StatusAccepted)
			return
		}

		if sessionID != "" {
			w.Header().Set("Mcp-Session-Id", sessionID)
		}
		if req.Method == "tools/list" {
			s.writeToolsListJSON(w, req.ID)
			return
		}
		resp := s.dispatchRPC(r.Context(), actor, req)
		writeJSON(w, http.StatusOK, resp)
		return

	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleLegacySSE(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.authenticateAndRateLimit(w, r)
	if !ok {
		return
	}
	sess, err := s.createSession(actorKeyIdentifier(actor), actor.CompanyID, true)
	if err != nil {
		writeJSONRPCError(w, http.StatusServiceUnavailable, nil, -32000, err.Error())
		return
	}
	defer func() {
		s.mu.Lock()
		delete(s.sessions, sess.ID)
		s.mu.Unlock()
	}()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("Deprecation", "true")
	w.Header().Set("X-Accel-Buffering", "no")

	flusher, _ := w.(http.Flusher)
	_, _ = fmt.Fprintf(w, "event: endpoint\ndata: /mcp/messages?sessionId=%s\n\n", sess.ID)
	if flusher != nil {
		flusher.Flush()
	}

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			_, _ = fmt.Fprintf(w, ": heartbeat\n\n")
			if flusher != nil {
				flusher.Flush()
			}
		case msg, open := <-sess.EventCh:
			if !open {
				return
			}
			_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", msg)
			if flusher != nil {
				flusher.Flush()
			}
		}
	}
}

func (s *Server) handleLegacyMessages(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.authenticateAndRateLimit(w, r)
	if !ok {
		return
	}
	sessionID := strings.TrimSpace(r.URL.Query().Get("sessionId"))
	if sessionID == "" {
		writeJSONRPCError(w, http.StatusBadRequest, nil, -32000, "Missing sessionId query parameter")
		return
	}
	sess, status, msg := s.lookupSession(sessionID, actorKeyIdentifier(actor))
	if sess == nil {
		writeJSONRPCError(w, status, nil, -32000, msg)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeJSONRPCError(w, http.StatusBadRequest, nil, -32700, "Failed to read body")
		return
	}
	var req rpcRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSONRPCError(w, http.StatusBadRequest, nil, -32700, "Invalid JSON-RPC payload")
		return
	}

	w.Header().Set("Deprecation", "true")
	resp := s.dispatchRPC(r.Context(), actor, req)
	encoded, _ := json.Marshal(resp)
	if sess.EventCh != nil {
		select {
		case sess.EventCh <- encoded:
		default:
		}
	}
	writeJSON(w, http.StatusAccepted, resp)
}

func (s *Server) dispatchRPC(ctx context.Context, actor *auth.Actor, req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": ProtocolVersion,
				"capabilities": map[string]any{
					"tools": map[string]any{"listChanged": false},
				},
				"serverInfo": map[string]any{
					"name":    "Polo PreSales",
					"version": "2.0.0",
				},
			},
		}

	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}

	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  s.cachedToolsResult,
		}

	case "tools/call":
		return s.handleToolCall(ctx, actor, req)

	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("Method not found: %s", req.Method)},
		}
	}
}

func (s *Server) handleToolCall(ctx context.Context, actor *auth.Actor, req rpcRequest) rpcResponse {
	var params struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
		DryRun    *bool          `json:"dryRun,omitempty"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
		if s.Metrics != nil {
			s.Metrics.IncMCPCall(true)
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32602, Message: "Invalid tools/call params: 'name' is required"},
		}
	}

	tool, ok := s.toolsMap[params.Name]
	if !ok {
		if s.Metrics != nil {
			s.Metrics.IncMCPCall(true)
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32602, Message: fmt.Sprintf("Unknown MCP tool: %s", params.Name)},
		}
	}

	// 1. Enforce exact non-hierarchical tool scope ('read', 'write', 'kam')!
	if !actor.HasMCPScope(tool.Scope) {
		if s.Metrics != nil {
			s.Metrics.IncMCPCall(true)
		}
		return toolErrorResult(req.ID, fmt.Sprintf("Forbidden: API key lacks required non-hierarchical MCP scope %q for tool %q", tool.Scope, tool.Name))
	}

	// 2. Determine real caller dryRun flag — NEVER hardcode dryRun=true (fixes legacy SEC-05 bug!).
	dryRun := false
	if params.DryRun != nil {
		dryRun = *params.DryRun
	} else if params.Arguments != nil {
		if v, exists := params.Arguments["dryRun"]; exists {
			if b, ok := v.(bool); ok {
				dryRun = b
			}
		} else if v, exists := params.Arguments["dry_run"]; exists {
			if b, ok := v.(bool); ok {
				dryRun = b
			}
		}
	}

	// 3. Enforce live fail-closed SERUM tool policy!
	if s.Serum != nil {
		env := ""
		if s.Config != nil {
			env = s.Config.SerumEnvironment
		}
		decision := s.Serum.EvaluateTool(ctx, actor.CompanyID, env, tool.Name, dryRun)
		if !decision.Allowed {
			if s.Metrics != nil {
				s.Metrics.IncMCPCall(true)
				s.Metrics.IncSerumDenial()
			}
			return toolErrorResult(req.ID, fmt.Sprintf("SERUM runtime denied tool %q (%s): %s", tool.Name, decision.Code, decision.Reason))
		}
	}

	// 4. Execute Odoo-backed handler
	out, err := tool.Handler(ctx, actor, params.Arguments, dryRun)
	if err != nil {
		if s.Metrics != nil {
			s.Metrics.IncMCPCall(true)
		}
		return toolErrorResult(req.ID, err.Error())
	}

	if s.Metrics != nil {
		s.Metrics.IncMCPCall(false)
	}
	pretty, _ := json.Marshal(out)
	return rpcResponse{
		JSONRPC: "2.0",
		ID:      req.ID,
		Result: map[string]any{
			"content": []map[string]any{
				{"type": "text", "text": string(pretty)},
			},
			"isError": false,
		},
	}
}

func toolErrorResult(id any, message string) rpcResponse {
	return rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result: map[string]any{
			"content": []map[string]any{
				{"type": "text", "text": message},
			},
			"isError": true,
		},
	}
}

func (s *Server) createSession(keyID string, companyID int, sse bool) (*mcpSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.sessions) >= MaxSessions {
		return nil, fmt.Errorf("server at MCP session capacity (%d) — try again later", MaxSessions)
	}
	now := time.Now()
	sess := &mcpSession{
		ID:         uuid.NewString(),
		KeyID:      keyID,
		CompanyID:  companyID,
		CreatedAt:  now,
		LastActive: now,
		SSE:        sse,
	}
	if sse {
		sess.EventCh = make(chan []byte, 32)
	}
	s.sessions[sess.ID] = sess
	return sess, nil
}

func (s *Server) lookupSession(sessionID, actorKeyID string) (*mcpSession, int, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[sessionID]
	if !ok {
		return nil, http.StatusNotFound, "Session not found"
	}
	if time.Since(sess.LastActive) > SessionTTL {
		delete(s.sessions, sessionID)
		return nil, http.StatusNotFound, "Session expired"
	}
	if sess.KeyID != actorKeyID {
		return nil, http.StatusForbidden, "Session belongs to a different API key"
	}
	sess.LastActive = time.Now()
	return sess, http.StatusOK, ""
}

func actorKeyIdentifier(actor *auth.Actor) string {
	if actor.APIKeyID != "" {
		return "key:" + actor.APIKeyID
	}
	return fmt.Sprintf("user:%d:%s", actor.CompanyID, actor.UserID)
}

func writeJSONRPCError(w http.ResponseWriter, status int, id any, code int, msg string) {
	writeJSON(w, status, rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &rpcError{Code: code, Message: msg},
	})
}

func (s *Server) writeToolsListJSON(w http.ResponseWriter, id any) {
	idBytes, err := json.Marshal(id)
	if err != nil {
		idBytes = []byte("null")
	}
	const prefix = `{"jsonrpc":"2.0","id":`
	const mid = `,"result":`
	totalLen := len(prefix) + len(idBytes) + len(mid) + len(s.cachedToolsResult) + 1
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(totalLen))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(prefix))
	_, _ = w.Write(idBytes)
	_, _ = w.Write([]byte(mid))
	_, _ = w.Write(s.cachedToolsResult)
	_, _ = w.Write([]byte{'}'})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func boolStatus(ok bool) string {
	if ok {
		return "up"
	}
	return "down"
}
