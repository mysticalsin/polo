package realtime

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/gorilla/websocket"
	"github.com/redis/go-redis/v9"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/auth"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/metrics"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/odoo"
)

// PresenceEntry preserves ALL wire fields (fixing legacy Zod stripping of name/avatarUrl/joinedAt!).
type PresenceEntry struct {
	UserID     string `json:"userId"`
	Name       string `json:"name"`
	AvatarURL  string `json:"avatarUrl"`
	EntityType string `json:"entityType"`
	EntityID   string `json:"entityId"`
	JoinedAt   string `json:"joinedAt"`
	CompanyID  int    `json:"companyId,omitempty"`
}

// EntityLock represents an active distributed TTL edit lock on a CRM/RFP record.
type EntityLock struct {
	EntityType string    `json:"entityType"`
	EntityID   string    `json:"entityId"`
	CompanyID  int       `json:"companyId"`
	UserID     string    `json:"userId"`
	UserName   string    `json:"userName"`
	AcquiredAt time.Time `json:"acquiredAt"`
	ExpiresAt  time.Time `json:"expiresAt"`
}

// RFPEvent represents a live stage transition emitted over SSE for an RFP orchestration.
type RFPEvent struct {
	CompanyID       int            `json:"companyId,omitempty"`
	OrchestrationID string         `json:"orchestrationId"`
	WorkspaceID     string         `json:"workspaceId"`
	Phase           string         `json:"phase"`
	Status          string         `json:"status"`
	ProgressPct     int            `json:"progressPct"`
	Message         string         `json:"message,omitempty"`
	Terminal        bool           `json:"terminal,omitempty"`
	Timestamp       string         `json:"timestamp"`
	Metadata        map[string]any `json:"metadata,omitempty"`
}

// YjsCompactedSnapshot stores the compacted Yjs CRDT payload returned by Rust polo-engine (/v1/crdt/compact).
type YjsCompactedSnapshot struct {
	CompactedUpdate string `json:"compacted_update"`
	StateVector     string `json:"state_vector"`
	UpdatesMerged   int    `json:"updates_merged"`
	InputBytes      int    `json:"input_bytes"`
	CompactedBytes  int    `json:"compacted_bytes"`
	Encrypted       bool   `json:"encrypted"`
	CompactedAt     string `json:"compacted_at"`
}

type wsClient struct {
	conn      *websocket.Conn
	companyID int
	presence  PresenceEntry
	send      chan []byte
}

type yjsRoom struct {
	mu                sync.Mutex
	clients           map[*websocket.Conn]struct{}
	updates           [][]byte
	compactedSnapshot *YjsCompactedSnapshot
}

// Hub coordinates unified WebSocket presence (/api/realtime), distributed TTL entity locks,
// SSE RFP progress streams, and Yjs CRDT sync (/api/yjs-sync) with Rust polo-engine compaction.
type Hub struct {
	Redis          *redis.Client
	Odoo           odoo.Client
	PoloEngineURL  string
	S2SSecret      string
	AllowedOrigins []string
	IsProduction   bool
	HTTPClient     *http.Client
	Metrics        *metrics.Registry
	Upgrader       websocket.Upgrader

	mu           sync.RWMutex
	clients      map[int]map[*wsClient]struct{} // companyID -> clients
	locks        map[string]*EntityLock         // companyID:type:id -> lock
	rfpSubs      map[string]map[chan RFPEvent]struct{}
	yjsRooms     map[string]*yjsRoom
	yjsSnapshots map[string]*YjsCompactedSnapshot // companyID:docID -> latest compacted snapshot
}

// NewHub initializes the unified realtime hub with origin-checked WebSocket upgrades.
func NewHub(rdb *redis.Client, oc odoo.Client, poloEngineURL string, reg *metrics.Registry) *Hub {
	h := &Hub{
		Redis:         rdb,
		Odoo:          oc,
		PoloEngineURL: strings.TrimRight(poloEngineURL, "/"),
		HTTPClient:    &http.Client{Timeout: 10 * time.Second},
		Metrics:       reg,
		clients:       make(map[int]map[*wsClient]struct{}),
		locks:         make(map[string]*EntityLock),
		rfpSubs:       make(map[string]map[chan RFPEvent]struct{}),
		yjsRooms:      make(map[string]*yjsRoom),
		yjsSnapshots:  make(map[string]*YjsCompactedSnapshot),
	}
	h.Upgrader = websocket.Upgrader{
		ReadBufferSize:  4096,
		WriteBufferSize: 4096,
		CheckOrigin:     h.checkOrigin,
	}
	return h
}

// ConfigureSecurity sets S2S HMAC credentials and WebSocket origin policy on the Hub.
func (h *Hub) ConfigureSecurity(s2sSecret string, allowedOrigins []string, isProduction bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.S2SSecret = strings.TrimSpace(s2sSecret)
	if allowedOrigins != nil {
		h.AllowedOrigins = append([]string(nil), allowedOrigins...)
	} else {
		h.AllowedOrigins = nil
	}
	h.IsProduction = isProduction
}

func (h *Hub) checkOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		// Non-browser native clients (CLI, server tests) omit Origin.
		return true
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" {
		return false
	}
	// Always permit same-origin WebSocket upgrades.
	if strings.EqualFold(parsed.Host, r.Host) {
		return true
	}
	h.mu.RLock()
	allowed := h.AllowedOrigins
	isProd := h.IsProduction
	h.mu.RUnlock()

	if len(allowed) > 0 {
		for _, a := range allowed {
			if strings.EqualFold(strings.TrimSpace(a), origin) {
				return true
			}
		}
		return false
	}
	// Only permit wildcard cross-origin in non-production when AllowedOrigins is empty.
	return !isProd
}

// ListPresence returns all active user presence records for a tenant (complete wire payload!).
func (h *Hub) ListPresence(companyID int) []PresenceEntry {
	h.mu.RLock()
	defer h.mu.RUnlock()
	room := h.clients[companyID]
	out := make([]PresenceEntry, 0, len(room))
	for c := range room {
		out = append(out, c.presence)
	}
	return out
}

// AcquireLock attempts to acquire or renew an exclusive TTL edit lock on an entity.
// Returns (lock, acquired, err). Another user holding a live lock causes acquired=false.
func (h *Hub) AcquireLock(ctx context.Context, companyID int, entityType, entityID, userID, userName string, ttl time.Duration) (*EntityLock, bool, error) {
	if ttl <= 0 {
		ttl = 2 * time.Minute
	}
	lockKey := fmt.Sprintf("%d:%s:%s", companyID, entityType, entityID)
	now := time.Now().UTC()
	newLock := &EntityLock{
		EntityType: entityType,
		EntityID:   entityID,
		CompanyID:  companyID,
		UserID:     userID,
		UserName:   userName,
		AcquiredAt: now,
		ExpiresAt:  now.Add(ttl),
	}

	if h.Redis != nil {
		raw, _ := json.Marshal(newLock)
		redisKey := "polo:lock:" + lockKey
		ok, err := h.Redis.SetNX(ctx, redisKey, raw, ttl).Result()
		if err == nil {
			if ok {
				return newLock, true, nil
			}
			// Check if already owned by the same user -> renew
			if curRaw, gerr := h.Redis.Get(ctx, redisKey).Bytes(); gerr == nil {
				var cur EntityLock
				if json.Unmarshal(curRaw, &cur) == nil {
					if cur.UserID == userID {
						_ = h.Redis.Set(ctx, redisKey, raw, ttl).Err()
						return newLock, true, nil
					}
					return &cur, false, nil
				}
			}
		}
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if cur, exists := h.locks[lockKey]; exists && cur.ExpiresAt.After(now) {
		if cur.UserID != userID {
			cp := *cur
			return &cp, false, nil
		}
	}
	h.locks[lockKey] = newLock
	cp := *newLock
	return &cp, true, nil
}

// ReleaseLock frees an entity edit lock if owned by userID (or if forceAdmin is true).
func (h *Hub) ReleaseLock(ctx context.Context, companyID int, entityType, entityID, userID string, forceAdmin bool) bool {
	lockKey := fmt.Sprintf("%d:%s:%s", companyID, entityType, entityID)
	if h.Redis != nil {
		redisKey := "polo:lock:" + lockKey
		if curRaw, err := h.Redis.Get(ctx, redisKey).Bytes(); err == nil {
			var cur EntityLock
			if json.Unmarshal(curRaw, &cur) == nil && (cur.UserID == userID || forceAdmin) {
				_ = h.Redis.Del(ctx, redisKey).Err()
			}
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if cur, exists := h.locks[lockKey]; exists {
		if cur.UserID == userID || forceAdmin {
			delete(h.locks, lockKey)
			return true
		}
		return false
	}
	return false
}

// GetLock returns the current non-expired lock on an entity, if any.
func (h *Hub) GetLock(ctx context.Context, companyID int, entityType, entityID string) *EntityLock {
	lockKey := fmt.Sprintf("%d:%s:%s", companyID, entityType, entityID)
	if h.Redis != nil {
		if curRaw, err := h.Redis.Get(ctx, "polo:lock:"+lockKey).Bytes(); err == nil {
			var cur EntityLock
			if json.Unmarshal(curRaw, &cur) == nil && cur.ExpiresAt.After(time.Now().UTC()) {
				return &cur
			}
		}
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	cur, ok := h.locks[lockKey]
	if !ok || !cur.ExpiresAt.After(time.Now().UTC()) {
		return nil
	}
	cp := *cur
	return &cp
}

// PublishRFPEvent pushes a live RFP orchestration stage update to company-scoped SSE subscribers (and Redis Pub/Sub).
func (h *Hub) PublishRFPEvent(ctx context.Context, ev RFPEvent) {
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	redisChannel := fmt.Sprintf("rfp:stream:%d:%s", ev.CompanyID, ev.OrchestrationID)
	subKey := fmt.Sprintf("%d:%s", ev.CompanyID, ev.OrchestrationID)
	if h.Redis != nil {
		if raw, err := json.Marshal(ev); err == nil {
			_ = h.Redis.Publish(ctx, redisChannel, raw).Err()
		}
	}
	h.mu.RLock()
	subs := h.rfpSubs[subKey]
	for ch := range subs {
		select {
		case ch <- ev:
		default:
		}
	}
	h.mu.RUnlock()
}

// HandleRealtimeWS serves WS /api/realtime (and /api/v1/realtime) with full presence broadcast.
func (h *Hub) HandleRealtimeWS(w http.ResponseWriter, r *http.Request) {
	actor, ok := auth.FromContext(r.Context())
	if !ok {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	conn, err := h.Upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	if h.Metrics != nil {
		h.Metrics.AddWSConn(1)
		defer h.Metrics.AddWSConn(-1)
	}

	entityType := r.URL.Query().Get("entityType")
	entityID := r.URL.Query().Get("entityId")
	client := &wsClient{
		conn:      conn,
		companyID: actor.CompanyID,
		presence: PresenceEntry{
			UserID:     actor.UserID,
			Name:       actor.Name,
			AvatarURL:  actor.AvatarURL,
			EntityType: entityType,
			EntityID:   entityID,
			JoinedAt:   time.Now().UTC().Format(time.RFC3339),
			CompanyID:  actor.CompanyID,
		},
		send: make(chan []byte, 64),
	}

	h.registerClient(client)
	h.broadcastPresence(actor.CompanyID)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for msg := range client.send {
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				return
			}
		}
	}()

	defer func() {
		h.unregisterClient(client)
		close(client.send)
		_ = conn.Close()
		<-done
		h.broadcastPresence(actor.CompanyID)
	}()

	for {
		_, payload, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var msg struct {
			Type       string `json:"type"`
			EntityType string `json:"entityType"`
			EntityID   string `json:"entityId"`
		}
		if json.Unmarshal(payload, &msg) != nil {
			continue
		}
		switch msg.Type {
		case "presence:update":
			h.mu.Lock()
			client.presence.EntityType = msg.EntityType
			client.presence.EntityID = msg.EntityID
			h.mu.Unlock()
			h.broadcastPresence(actor.CompanyID)
		case "lock:acquire":
			lock, acquired, _ := h.AcquireLock(r.Context(), actor.CompanyID, msg.EntityType, msg.EntityID, actor.UserID, actor.Name, 2*time.Minute)
			resp, _ := json.Marshal(map[string]any{"type": "lock:result", "acquired": acquired, "lock": lock})
			select {
			case client.send <- resp:
			default:
			}
		case "lock:release":
			released := h.ReleaseLock(r.Context(), actor.CompanyID, msg.EntityType, msg.EntityID, actor.UserID, actor.IsAdmin)
			resp, _ := json.Marshal(map[string]any{"type": "lock:released", "released": released, "entityType": msg.EntityType, "entityId": msg.EntityID})
			select {
			case client.send <- resp:
			default:
			}
		case "ping":
			pong, _ := json.Marshal(map[string]any{"type": "pong", "ts": time.Now().UTC().Format(time.RFC3339)})
			select {
			case client.send <- pong:
			default:
			}
		}
	}
}

func (h *Hub) registerClient(c *wsClient) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.clients[c.companyID] == nil {
		h.clients[c.companyID] = make(map[*wsClient]struct{})
	}
	h.clients[c.companyID][c] = struct{}{}
}

func (h *Hub) unregisterClient(c *wsClient) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if room := h.clients[c.companyID]; room != nil {
		delete(room, c)
		if len(room) == 0 {
			delete(h.clients, c.companyID)
		}
	}
}

func (h *Hub) broadcastPresence(companyID int) {
	entries := h.ListPresence(companyID)
	envelope, err := json.Marshal(map[string]any{
		"type":      "presence:state",
		"companyId": companyID,
		"users":     entries,
	})
	if err != nil {
		return
	}
	h.mu.RLock()
	room := h.clients[companyID]
	for c := range room {
		select {
		case c.send <- envelope:
		default:
		}
	}
	h.mu.RUnlock()
}

// HandleRFPStreamSSE serves GET /api/v1/bid-workspaces/{workspaceId}/rfp/{orchestrationId}/stream
// using tenant-namespaced Redis Pub/Sub (plus in-process broker) with 30s heartbeats and automatic close on terminal state.
func (h *Hub) HandleRFPStreamSSE(w http.ResponseWriter, r *http.Request) {
	actor, ok := auth.FromContext(r.Context())
	if !ok {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	workspaceID := chi.URLParam(r, "workspaceId")
	orchID := chi.URLParam(r, "orchestrationId")

	// Emit initial snapshot — strictly fail closed (404) if orchestration does not exist in actor.CompanyID!
	initial := RFPEvent{
		CompanyID:       actor.CompanyID,
		OrchestrationID: orchID,
		WorkspaceID:     workspaceID,
		Phase:           "connected",
		Status:          "streaming",
		ProgressPct:     0,
		Timestamp:       time.Now().UTC().Format(time.RFC3339),
	}
	if h.Odoo != nil {
		domain := []any{[]any{"legacy_uuid", "=", orchID}}
		if numID, err := strconv.Atoi(orchID); err == nil && numID > 0 {
			domain = []any{"|", []any{"legacy_uuid", "=", orchID}, []any{"id", "=", numID}}
		}
		rows, err := h.Odoo.SearchRead(r.Context(), actor.CompanyID, "polo.rfp.orchestration",
			domain,
			odoo.SearchOptions{Fields: []string{"id", "state", "current_phase", "completed_phases_json"}, Limit: 1},
		)
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"error":"odoo_unavailable","message":"Failed to verify RFP orchestration ownership"}`))
			return
		}
		if len(rows) == 0 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not_found","message":"RFP orchestration not found in company scope"}`))
			return
		}
		if st, ok := rows[0]["state"].(string); ok && st != "" {
			initial.Status = st
			initial.Terminal = st == "completed" || st == "failed" || st == "cancelled"
		}
		if ph, ok := rows[0]["current_phase"].(string); ok && ph != "" {
			initial.Phase = ph
		}
		if rawPhases, ok := rows[0]["completed_phases_json"].(string); ok && rawPhases != "" {
			var done []string
			if json.Unmarshal([]byte(rawPhases), &done) == nil {
				pct := (len(done) * 100) / 9
				if pct > 100 {
					pct = 100
				}
				initial.ProgressPct = pct
			}
		}
	}

	if h.Metrics != nil {
		h.Metrics.AddSSEStream(1)
		defer h.Metrics.AddSSEStream(-1)
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	flusher, _ := w.(http.Flusher)

	writeSSEEvent(w, "rfp_status", initial)
	if flusher != nil {
		flusher.Flush()
	}
	if initial.Terminal || r.URL.Query().Get("once") == "1" {
		return
	}

	subKey := fmt.Sprintf("%d:%s", actor.CompanyID, orchID)
	evCh := make(chan RFPEvent, 32)
	h.mu.Lock()
	if h.rfpSubs[subKey] == nil {
		h.rfpSubs[subKey] = make(map[chan RFPEvent]struct{})
	}
	h.rfpSubs[subKey][evCh] = struct{}{}
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.rfpSubs[subKey], evCh)
		if len(h.rfpSubs[subKey]) == 0 {
			delete(h.rfpSubs, subKey)
		}
		h.mu.Unlock()
	}()

	var pubsub *redis.PubSub
	var redisCh <-chan *redis.Message
	if h.Redis != nil {
		redisChannel := fmt.Sprintf("rfp:stream:%d:%s", actor.CompanyID, orchID)
		pubsub = h.Redis.Subscribe(r.Context(), redisChannel)
		defer pubsub.Close()
		redisCh = pubsub.Channel()
	}

	heartbeat := time.NewTicker(30 * time.Second)
	defer heartbeat.Stop()
	maxLifetime := time.NewTimer(30 * time.Minute)
	defer maxLifetime.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-maxLifetime.C:
			return
		case <-heartbeat.C:
			_, _ = fmt.Fprintf(w, ": heartbeat %d\n\n", time.Now().Unix())
			if flusher != nil {
				flusher.Flush()
			}
		case ev := <-evCh:
			writeSSEEvent(w, "rfp_status", ev)
			if flusher != nil {
				flusher.Flush()
			}
			if ev.Terminal {
				return
			}
		case msg, open := <-redisCh:
			if !open {
				redisCh = nil
				continue
			}
			var ev RFPEvent
			if json.Unmarshal([]byte(msg.Payload), &ev) == nil {
				writeSSEEvent(w, "rfp_status", ev)
				if flusher != nil {
					flusher.Flush()
				}
				if ev.Terminal {
					return
				}
			}
		}
	}
}

func writeSSEEvent(w io.Writer, event string, payload any) {
	raw, _ := json.Marshal(payload)
	_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, raw)
}

// HandleYjsSyncWS serves WS /api/yjs-sync (and /api/v1/yjs-sync), relaying CRDT frames across
// tenant-scoped rooms and forwarding compaction/encryption requests to Rust polo-engine (/v1/crdt/compact).
func (h *Hub) HandleYjsSyncWS(w http.ResponseWriter, r *http.Request) {
	actor, ok := auth.FromContext(r.Context())
	if !ok {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	docID := r.URL.Query().Get("docId")
	if docID == "" {
		docID = r.URL.Query().Get("room")
	}
	if docID == "" {
		http.Error(w, `{"error":"docId query parameter required"}`, http.StatusBadRequest)
		return
	}

	conn, err := h.Upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	// Prevent OOM DoS from oversized WebSocket frames (BANK-20)
	conn.SetReadLimit(1 << 20)
	if h.Metrics != nil {
		h.Metrics.AddWSConn(1)
		defer h.Metrics.AddWSConn(-1)
	}

	roomKey := fmt.Sprintf("%d:%s", actor.CompanyID, docID)
	room := h.getOrCreateYjsRoom(roomKey)
	room.mu.Lock()
	room.clients[conn] = struct{}{}
	room.mu.Unlock()

	defer func() {
		room.mu.Lock()
		delete(room.clients, conn)
		room.mu.Unlock()
		_ = conn.Close()
	}()

	for {
		msgType, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		room.mu.Lock()
		if msgType == websocket.BinaryMessage && len(data) > 0 {
			cp := append([]byte(nil), data...)
			room.updates = append(room.updates, cp)
			// Forward to Rust polo-engine compaction every 100 updates
			if len(room.updates) >= 100 && h.PoloEngineURL != "" {
				batch := room.updates
				room.updates = nil
				go h.compactWithRustEngine(actor.CompanyID, actor.CompanyUUID, docID, batch)
			}
		}
		for peer := range room.clients {
			if peer == conn {
				continue
			}
			_ = peer.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_ = peer.WriteMessage(msgType, data)
		}
		room.mu.Unlock()
	}
}

func (h *Hub) getOrCreateYjsRoom(roomKey string) *yjsRoom {
	h.mu.Lock()
	defer h.mu.Unlock()
	room, ok := h.yjsRooms[roomKey]
	if !ok {
		if len(h.yjsRooms) >= 2000 {
			for k, r := range h.yjsRooms {
				r.mu.Lock()
				empty := len(r.clients) == 0
				r.mu.Unlock()
				if empty {
					delete(h.yjsRooms, k)
				}
			}
		}
		room = &yjsRoom{clients: make(map[*websocket.Conn]struct{})}
		h.yjsRooms[roomKey] = room
	}
	return room
}

// GetYjsSnapshot returns the latest compacted Yjs CRDT snapshot for a tenant document (Redis or in-memory).
func (h *Hub) GetYjsSnapshot(ctx context.Context, companyID int, docID string) (*YjsCompactedSnapshot, bool) {
	roomKey := fmt.Sprintf("%d:%s", companyID, docID)
	rKey := fmt.Sprintf("tenant:%d:yjs:snapshot:%s", companyID, docID)
	if h.Redis != nil {
		if raw, err := h.Redis.Get(ctx, rKey).Bytes(); err == nil && len(raw) > 0 {
			var snap YjsCompactedSnapshot
			if json.Unmarshal(raw, &snap) == nil && snap.CompactedUpdate != "" {
				return &snap, true
			}
		}
	}
	h.mu.RLock()
	snap, ok := h.yjsSnapshots[roomKey]
	h.mu.RUnlock()
	if !ok || snap == nil {
		return nil, false
	}
	cp := *snap
	return &cp, true
}

func (h *Hub) compactWithRustEngine(companyID int, orgID, docID string, updates [][]byte) {
	if h.PoloEngineURL == "" || len(updates) == 0 {
		return
	}
	h.mu.RLock()
	s2sSecret := h.S2SSecret
	isProd := h.IsProduction
	h.mu.RUnlock()
	if s2sSecret == "" && isProd {
		return
	}

	encoded := make([]string, len(updates))
	for i, u := range updates {
		encoded[i] = base64.StdEncoding.EncodeToString(u)
	}
	// Raw Yjs V1 deltas over WSS are plaintext updates; pass encrypted=false so Rust
	// /v1/crdt/compact merges them cleanly without 422 decrypt errors (BANK-11 fix).
	body, _ := json.Marshal(map[string]any{
		"org_id":    orgID,
		"doc_id":    docID,
		"updates":   encoded,
		"encrypted": false,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.PoloEngineURL+"/v1/crdt/compact", bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if s2sSecret != "" {
		if err := odoo.SignS2SRequest(req, s2sSecret, body); err != nil {
			return
		}
	}
	resp, err := h.HTTPClient.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil || resp.StatusCode < 200 || resp.StatusCode >= 300 || len(respBytes) == 0 {
		return
	}
	var snap YjsCompactedSnapshot
	if err := json.Unmarshal(respBytes, &snap); err != nil || snap.CompactedUpdate == "" {
		return
	}
	snap.CompactedAt = time.Now().UTC().Format(time.RFC3339)

	roomKey := fmt.Sprintf("%d:%s", companyID, docID)
	rKey := fmt.Sprintf("tenant:%d:yjs:snapshot:%s", companyID, docID)
	if h.Redis != nil {
		if stored, err := json.Marshal(&snap); err == nil {
			_ = h.Redis.Set(ctx, rKey, stored, 24*time.Hour).Err()
		}
	}
	h.mu.Lock()
	if len(h.yjsSnapshots) > 2000 {
		h.yjsSnapshots = make(map[string]*YjsCompactedSnapshot)
	}
	h.yjsSnapshots[roomKey] = &snap
	room := h.yjsRooms[roomKey]
	h.mu.Unlock()
	if room != nil {
		room.mu.Lock()
		room.compactedSnapshot = &snap
		room.mu.Unlock()
	}
}
