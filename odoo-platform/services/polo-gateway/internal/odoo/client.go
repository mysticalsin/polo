package odoo

import (
	"bytes"
	"container/list"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

var (
	ErrAccessDenied = errors.New("odoo access denied")
	ErrNotFound     = errors.New("odoo record not found")
	ErrValidation   = errors.New("odoo validation error")
	ErrConflict     = errors.New("odoo serialization or uniqueness conflict")
	ErrUnauthorized = errors.New("odoo authentication failed")
	ErrUnavailable  = errors.New("odoo service unavailable")
)

// RPCError preserves structured Odoo JSON-RPC / S2S error metadata for HTTP status mapping.
type RPCError struct {
	Kind       error
	StatusCode int
	OdooName   string
	Message    string
}

func (e *RPCError) Error() string {
	if e.OdooName != "" {
		return fmt.Sprintf("%s: %s", e.OdooName, e.Message)
	}
	return e.Message
}

func (e *RPCError) Unwrap() error { return e.Kind }

// SearchOptions configures search_read pagination and Odoo ORM context.
type SearchOptions struct {
	Fields     []string
	Offset     int
	Limit      int
	Order      string
	ActiveTest *bool
}

// ReadGroupOptions configures Odoo read_group aggregation calls.
type ReadGroupOptions struct {
	Fields     []string
	GroupBy    []string
	Offset     int
	Limit      int
	OrderBy    string
	Lazy       bool
	ActiveTest *bool
}

// Client defines the Odoo 18.0 Community JSON-RPC 2.0 + Signed S2S HTTP interface.
type Client interface {
	Ping(ctx context.Context) error
	Authenticate(ctx context.Context) (int, error)
	ExecuteKW(ctx context.Context, companyID int, model, method string, args []any, kwargs map[string]any, out any) error
	SearchRead(ctx context.Context, companyID int, model string, domain []any, opts SearchOptions) ([]map[string]any, error)
	SearchCount(ctx context.Context, companyID int, model string, domain []any) (int, error)
	ReadGroup(ctx context.Context, companyID int, model string, domain []any, opts ReadGroupOptions) ([]map[string]any, error)
	Create(ctx context.Context, companyID int, model string, vals map[string]any) (int, error)
	Write(ctx context.Context, companyID int, model string, ids []int, vals map[string]any) (bool, error)
	Unlink(ctx context.Context, companyID int, model string, ids []int) (bool, error)
	CallS2S(ctx context.Context, method, path string, companyID int, payload any, out any) (int, error)
	ResolveIDByUUID(ctx context.Context, companyID int, model, legacyUUID string) (int, error)
	ResolveUUIDByID(ctx context.Context, companyID int, model string, id int) (string, error)
}

// ClientConfig configures the production HTTP Odoo 18 client.
type ClientConfig struct {
	BaseURL     string
	DB          string
	Login       string
	APIKey      string
	S2SSecret   string
	HTTPClient  *http.Client
	Redis       *redis.Client
	CacheSize   int
	CacheTTL    time.Duration
	MaxRetries  int
	BaseBackoff time.Duration
}

// HTTPClient is a high-concurrency, pooled Odoo 18.0 Community JSON-RPC & S2S client.
type HTTPClient struct {
	baseURL     string
	db          string
	login       string
	apiKey      string
	s2sSecret   string
	httpClient  *http.Client
	redisClient *redis.Client
	cacheTTL    time.Duration
	maxRetries  int
	baseBackoff time.Duration

	reqID atomic.Int64

	uidMu sync.RWMutex
	uid   int

	uuidToID *lruCache
	idToUUID *lruCache
}

// NewHTTPClient creates a production-tuned Odoo 18.0 client with connection pooling and LRU/Redis UUID caching.
func NewHTTPClient(cfg ClientConfig) *HTTPClient {
	hc := cfg.HTTPClient
	if hc == nil {
		transport := &http.Transport{
			MaxIdleConns:          128,
			MaxIdleConnsPerHost:   64,
			MaxConnsPerHost:       96,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
		}
		hc = &http.Client{
			Transport: transport,
			Timeout:   35 * time.Second,
		}
	}
	cacheSize := cfg.CacheSize
	if cacheSize <= 0 {
		cacheSize = 4096
	}
	cacheTTL := cfg.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = 5 * time.Minute
	}
	maxRetries := cfg.MaxRetries
	if maxRetries <= 0 {
		maxRetries = 3
	}
	baseBackoff := cfg.BaseBackoff
	if baseBackoff <= 0 {
		baseBackoff = 50 * time.Millisecond
	}

	return &HTTPClient{
		baseURL:     strings.TrimRight(cfg.BaseURL, "/"),
		db:          cfg.DB,
		login:       cfg.Login,
		apiKey:      cfg.APIKey,
		s2sSecret:   cfg.S2SSecret,
		httpClient:  hc,
		redisClient: cfg.Redis,
		cacheTTL:    cacheTTL,
		maxRetries:  maxRetries,
		baseBackoff: baseBackoff,
		uuidToID:    newLRUCache(cacheSize),
		idToUUID:    newLRUCache(cacheSize),
	}
}

type jsonRPCRequest struct {
	JSONRPC string         `json:"jsonrpc"`
	Method  string         `json:"method"`
	Params  map[string]any `json:"params"`
	ID      int64          `json:"id"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int64           `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int               `json:"code"`
	Message string            `json:"message"`
	Data    *jsonRPCErrorData `json:"data,omitempty"`
}

type jsonRPCErrorData struct {
	Name      string `json:"name"`
	Message   string `json:"message"`
	Debug     string `json:"debug"`
	Exception string `json:"exception_type"`
}

// Ping verifies Odoo reachability via S2S /polo/internal/v1/health or /web/health.
func (c *HTTPClient) Ping(ctx context.Context) error {
	if c.s2sSecret != "" {
		var out map[string]any
		status, err := c.CallS2S(ctx, http.MethodGet, "/polo/internal/v1/health", 0, nil, &out)
		if err == nil && status == http.StatusOK {
			return nil
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/web/health", nil)
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 400 {
		return fmt.Errorf("%w: status %d", ErrUnavailable, resp.StatusCode)
	}
	return nil
}

// Authenticate performs JSON-RPC common.authenticate and caches the resulting Odoo UID.
func (c *HTTPClient) Authenticate(ctx context.Context) (int, error) {
	c.uidMu.RLock()
	if c.uid > 0 {
		uid := c.uid
		c.uidMu.RUnlock()
		return uid, nil
	}
	c.uidMu.RUnlock()

	c.uidMu.Lock()
	defer c.uidMu.Unlock()
	if c.uid > 0 {
		return c.uid, nil
	}

	params := map[string]any{
		"service": "common",
		"method":  "authenticate",
		"args":    []any{c.db, c.login, c.apiKey, map[string]any{}},
	}
	raw, err := c.callJSONRPCOnce(ctx, params)
	if err != nil {
		return 0, err
	}
	// Odoo returns `false` on authentication failure and integer UID on success.
	var uid int
	if err := json.Unmarshal(raw, &uid); err != nil || uid <= 0 {
		return 0, &RPCError{Kind: ErrUnauthorized, StatusCode: http.StatusUnauthorized, Message: "Odoo common.authenticate rejected credentials"}
	}
	c.uid = uid
	return uid, nil
}

// ExecuteKW invokes Odoo object.execute_kw with allowed_company_ids context and PostgreSQL 40001 serialization retries.
func (c *HTTPClient) ExecuteKW(ctx context.Context, companyID int, model, method string, args []any, kwargs map[string]any, out any) error {
	uid, err := c.Authenticate(ctx)
	if err != nil {
		return err
	}

	kw := make(map[string]any, len(kwargs)+1)
	for k, v := range kwargs {
		kw[k] = v
	}

	ctxMap := map[string]any{}
	if existingCtx, ok := kw["context"].(map[string]any); ok {
		for k, v := range existingCtx {
			ctxMap[k] = v
		}
	}
	if companyID > 0 {
		ctxMap["allowed_company_ids"] = []int{companyID}
	}
	if _, hasActiveTest := ctxMap["active_test"]; !hasActiveTest {
		ctxMap["active_test"] = true
	}
	kw["context"] = ctxMap

	if args == nil {
		args = []any{}
	}

	params := map[string]any{
		"service": "object",
		"method":  "execute_kw",
		"args":    []any{c.db, uid, c.apiKey, model, method, args, kw},
	}

	var lastErr error
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		raw, rpcErr := c.callJSONRPCOnce(ctx, params)
		if rpcErr == nil {
			if out != nil && len(raw) > 0 {
				if err := json.Unmarshal(raw, out); err != nil {
					return fmt.Errorf("decode odoo %s.%s result: %w", model, method, err)
				}
			}
			return nil
		}
		lastErr = rpcErr
		if !isSerializationFailure(rpcErr) || attempt == c.maxRetries {
			return rpcErr
		}
		backoff := c.baseBackoff * time.Duration(1<<attempt)
		jitter := time.Duration(rand.Int63n(int64(c.baseBackoff) + 1))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoff + jitter):
		}
	}
	return lastErr
}

func (c *HTTPClient) callJSONRPCOnce(ctx context.Context, params map[string]any) (json.RawMessage, error) {
	payload := jsonRPCRequest{
		JSONRPC: "2.0",
		Method:  "call",
		Params:  params,
		ID:      c.reqID.Add(1),
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/jsonrpc", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, &RPCError{Kind: ErrUnavailable, StatusCode: http.StatusBadGateway, Message: err.Error()}
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, &RPCError{Kind: ErrUnavailable, StatusCode: http.StatusBadGateway, Message: err.Error()}
	}
	if resp.StatusCode >= 500 {
		return nil, &RPCError{Kind: ErrUnavailable, StatusCode: resp.StatusCode, Message: fmt.Sprintf("odoo HTTP %d", resp.StatusCode)}
	}

	var rpcResp jsonRPCResponse
	if err := json.Unmarshal(respBytes, &rpcResp); err != nil {
		return nil, fmt.Errorf("invalid odoo jsonrpc response: %w", err)
	}
	if rpcResp.Error != nil {
		return nil, mapOdooRPCError(rpcResp.Error)
	}
	return rpcResp.Result, nil
}

func mapOdooRPCError(e *jsonRPCError) *RPCError {
	name := ""
	msg := e.Message
	debug := ""
	if e.Data != nil {
		name = e.Data.Name
		if e.Data.Message != "" {
			msg = e.Data.Message
		}
		debug = e.Data.Debug
	}
	combined := strings.ToLower(name + " " + msg + " " + debug)

	switch {
	case strings.Contains(combined, "serializationfailure") || strings.Contains(combined, "40001") || strings.Contains(combined, "could not serialize access"):
		return &RPCError{Kind: ErrConflict, StatusCode: http.StatusConflict, OdooName: "psycopg2.errors.SerializationFailure", Message: msg}
	case strings.Contains(name, "AccessError") || strings.Contains(name, "AccessDenied"):
		return &RPCError{Kind: ErrAccessDenied, StatusCode: http.StatusForbidden, OdooName: name, Message: msg}
	case strings.Contains(name, "MissingError"):
		return &RPCError{Kind: ErrNotFound, StatusCode: http.StatusNotFound, OdooName: name, Message: msg}
	case strings.Contains(combined, "uniqueviolation") || strings.Contains(combined, "duplicate key"):
		return &RPCError{Kind: ErrConflict, StatusCode: http.StatusConflict, OdooName: name, Message: msg}
	case strings.Contains(name, "ValidationError") || strings.Contains(name, "UserError"):
		return &RPCError{Kind: ErrValidation, StatusCode: http.StatusBadRequest, OdooName: name, Message: msg}
	default:
		return &RPCError{Kind: ErrUnavailable, StatusCode: http.StatusBadGateway, OdooName: name, Message: msg}
	}
}

func isSerializationFailure(err error) bool {
	var rpcErr *RPCError
	if errors.As(err, &rpcErr) {
		return rpcErr.OdooName == "psycopg2.errors.SerializationFailure"
	}
	return false
}

// SearchRead runs Odoo search_read with mandatory max limit <= 200 and normalizes Odoo `false` values to nil.
func (c *HTTPClient) SearchRead(ctx context.Context, companyID int, model string, domain []any, opts SearchOptions) ([]map[string]any, error) {
	if domain == nil {
		domain = []any{}
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	kwargs := map[string]any{
		"limit": limit,
	}
	if len(opts.Fields) > 0 {
		kwargs["fields"] = opts.Fields
	}
	if opts.Offset > 0 {
		kwargs["offset"] = opts.Offset
	}
	if opts.Order != "" {
		kwargs["order"] = opts.Order
	}
	if opts.ActiveTest != nil {
		kwargs["context"] = map[string]any{"active_test": *opts.ActiveTest}
	}

	var rows []map[string]any
	if err := c.ExecuteKW(ctx, companyID, model, "search_read", []any{domain}, kwargs, &rows); err != nil {
		return nil, err
	}
	return NormalizeRecords(rows, nil), nil
}

// SearchCount counts records matching domain in Odoo.
func (c *HTTPClient) SearchCount(ctx context.Context, companyID int, model string, domain []any) (int, error) {
	if domain == nil {
		domain = []any{}
	}
	var count int
	if err := c.ExecuteKW(ctx, companyID, model, "search_count", []any{domain}, nil, &count); err != nil {
		return 0, err
	}
	return count, nil
}

// ReadGroup invokes Odoo's public read_group API (never private _read_group).
func (c *HTTPClient) ReadGroup(ctx context.Context, companyID int, model string, domain []any, opts ReadGroupOptions) ([]map[string]any, error) {
	if domain == nil {
		domain = []any{}
	}
	kwargs := map[string]any{
		"lazy": opts.Lazy,
	}
	if opts.Offset > 0 {
		kwargs["offset"] = opts.Offset
	}
	if opts.Limit > 0 {
		kwargs["limit"] = opts.Limit
	}
	if opts.OrderBy != "" {
		kwargs["orderby"] = opts.OrderBy
	}
	if opts.ActiveTest != nil {
		kwargs["context"] = map[string]any{"active_test": *opts.ActiveTest}
	}

	var rows []map[string]any
	if err := c.ExecuteKW(ctx, companyID, model, "read_group", []any{domain, opts.Fields, opts.GroupBy}, kwargs, &rows); err != nil {
		return nil, err
	}
	return NormalizeRecords(rows, nil), nil
}

// Create creates a record in Odoo and returns its integer ID.
func (c *HTTPClient) Create(ctx context.Context, companyID int, model string, vals map[string]any) (int, error) {
	var id int
	if err := c.ExecuteKW(ctx, companyID, model, "create", []any{vals}, nil, &id); err != nil {
		return 0, err
	}
	if legacyUUID, ok := vals["legacy_uuid"].(string); ok && legacyUUID != "" && id > 0 {
		c.cacheMapping(ctx, companyID, model, legacyUUID, id)
	}
	return id, nil
}

// Write updates records by IDs in Odoo.
func (c *HTTPClient) Write(ctx context.Context, companyID int, model string, ids []int, vals map[string]any) (bool, error) {
	var ok bool
	if err := c.ExecuteKW(ctx, companyID, model, "write", []any{ids, vals}, nil, &ok); err != nil {
		return false, err
	}
	return ok, nil
}

// Unlink deletes records by IDs in Odoo.
func (c *HTTPClient) Unlink(ctx context.Context, companyID int, model string, ids []int) (bool, error) {
	var ok bool
	if err := c.ExecuteKW(ctx, companyID, model, "unlink", []any{ids}, nil, &ok); err != nil {
		return false, err
	}
	return ok, nil
}

// SignS2S computes the exact canonical HMAC-SHA256 signature expected by polo_core/controllers/internal_api.py:
// payload = "<unix_ts>.<METHOD>.<path>." + rawBody, returning "sha256=<hex>".
func SignS2S(secret string, ts int64, method, path string, rawBody []byte) string {
	mac := hmac.New(sha256.New, []byte(strings.TrimSpace(secret)))
	prefix := fmt.Sprintf("%d.%s.%s.", ts, strings.ToUpper(method), path)
	mac.Write([]byte(prefix))
	mac.Write(rawBody)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// SignS2SRequest attaches canonical X-Polo-S2S-Timestamp and X-Polo-S2S-Signature headers to an outbound
// HTTP request destined for Odoo, polo-engine, or polo-ai. Fails closed if secret is empty.
func SignS2SRequest(req *http.Request, secret string, rawBody []byte) error {
	cleaned := strings.TrimSpace(secret)
	if cleaned == "" {
		return &RPCError{Kind: ErrUnavailable, StatusCode: http.StatusServiceUnavailable, Message: "POLO_S2S_SECRET not configured"}
	}
	ts := time.Now().Unix()
	sig := SignS2S(cleaned, ts, req.Method, req.URL.Path, rawBody)
	req.Header.Set("X-Polo-S2S-Timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("X-Polo-S2S-Signature", sig)
	return nil
}

// CallS2S executes a signed Service-to-Service HTTP call to Odoo `/polo/internal/v1/...`.
func (c *HTTPClient) CallS2S(ctx context.Context, method, path string, companyID int, payload any, out any) (int, error) {
	if strings.TrimSpace(c.s2sSecret) == "" {
		return http.StatusServiceUnavailable, &RPCError{Kind: ErrUnavailable, StatusCode: http.StatusServiceUnavailable, Message: "POLO_S2S_SECRET not configured"}
	}

	var bodyBytes []byte
	var err error
	if payload != nil {
		bodyBytes, err = json.Marshal(payload)
		if err != nil {
			return 0, err
		}
	}

	ts := time.Now().Unix()
	signPath := strings.SplitN(path, "?", 2)[0]
	sig := SignS2S(c.s2sSecret, ts, method, signPath, bodyBytes)

	var bodyReader io.Reader
	if len(bodyBytes) > 0 {
		bodyReader = bytes.NewReader(bodyBytes)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return 0, err
	}
	if len(bodyBytes) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Polo-S2S-Timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("X-Polo-S2S-Signature", sig)
	if companyID > 0 {
		req.Header.Set("X-Polo-Company-Id", strconv.Itoa(companyID))
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return http.StatusBadGateway, &RPCError{Kind: ErrUnavailable, StatusCode: http.StatusBadGateway, Message: err.Error()}
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return resp.StatusCode, &RPCError{Kind: ErrUnavailable, StatusCode: http.StatusBadGateway, Message: err.Error()}
	}

	if resp.StatusCode >= 400 {
		var errPayload struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(respBytes, &errPayload)
		msg := errPayload.Error
		if msg == "" {
			msg = fmt.Sprintf("Odoo S2S %s %s failed with status %d", method, path, resp.StatusCode)
		}
		kind := ErrUnavailable
		switch resp.StatusCode {
		case http.StatusBadRequest:
			kind = ErrValidation
		case http.StatusUnauthorized:
			kind = ErrUnauthorized
		case http.StatusForbidden:
			kind = ErrAccessDenied
		case http.StatusNotFound:
			kind = ErrNotFound
		case http.StatusConflict:
			kind = ErrConflict
		}
		return resp.StatusCode, &RPCError{Kind: kind, StatusCode: resp.StatusCode, Message: msg}
	}

	if out != nil && len(respBytes) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return resp.StatusCode, fmt.Errorf("decode s2s response: %w", err)
		}
	}
	return resp.StatusCode, nil
}

// ResolveIDByUUID translates a Polo legacy_uuid (or numeric string) to an Odoo integer ID
// using bounded LRU + optional Redis caching before falling back to Odoo search_read.
// For numeric IDs when companyID > 0, strictly verifies tenant ownership in Odoo (closes HIGH-2 cross-tenant FK binding!).
func (c *HTTPClient) ResolveIDByUUID(ctx context.Context, companyID int, model, legacyUUID string) (int, error) {
	trimmed := strings.TrimSpace(legacyUUID)
	if trimmed == "" {
		return 0, ErrNotFound
	}
	if numericID, err := strconv.Atoi(trimmed); err == nil && numericID > 0 {
		if companyID <= 0 || model == "res.company" || model == "res.country" || model == "res.currency" {
			return numericID, nil
		}
		ownKey := fmt.Sprintf("own:%d:%s:%d", companyID, model, numericID)
		ownRedisKey := fmt.Sprintf("tenant:%d:idown:%s:%d", companyID, model, numericID)
		if v, ok := c.uuidToID.Get(ownKey); ok {
			if id, ok := v.(int); ok && id == numericID {
				return numericID, nil
			}
		}
		if c.redisClient != nil {
			if raw, err := c.redisClient.Get(ctx, ownRedisKey).Result(); err == nil && raw == "1" {
				c.uuidToID.Set(ownKey, numericID, c.cacheTTL)
				return numericID, nil
			}
		}
		var domain []any
		if model == "res.partner" || model == "crm.stage" || model == "res.users" {
			domain = []any{[]any{"id", "=", numericID}, "|", []any{"company_id", "=", companyID}, []any{"company_id", "=", false}}
		} else {
			domain = []any{[]any{"id", "=", numericID}, []any{"company_id", "=", companyID}}
		}
		rows, err := c.SearchRead(ctx, companyID, model, domain, SearchOptions{
			Fields: []string{"id"},
			Limit:  1,
		})
		if err != nil {
			return 0, err
		}
		if len(rows) == 0 {
			return 0, ErrNotFound
		}
		c.uuidToID.Set(ownKey, numericID, c.cacheTTL)
		if c.redisClient != nil {
			_ = c.redisClient.Set(ctx, ownRedisKey, "1", c.cacheTTL).Err()
		}
		return numericID, nil
	}

	cacheKey := fmt.Sprintf("u2i:%d:%s:%s", companyID, model, trimmed)
	redisKey := fmt.Sprintf("tenant:%d:idmap:u2i:%s:%s", companyID, model, trimmed)
	if v, ok := c.uuidToID.Get(cacheKey); ok {
		if id, ok := v.(int); ok && id > 0 {
			return id, nil
		}
	}
	if c.redisClient != nil {
		if raw, err := c.redisClient.Get(ctx, redisKey).Result(); err == nil {
			if id, err := strconv.Atoi(raw); err == nil && id > 0 {
				c.uuidToID.Set(cacheKey, id, c.cacheTTL)
				return id, nil
			}
		}
	}

	rows, err := c.SearchRead(ctx, companyID, model, []any{[]any{"legacy_uuid", "=", trimmed}}, SearchOptions{
		Fields: []string{"id", "legacy_uuid"},
		Limit:  1,
	})
	if err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		return 0, ErrNotFound
	}
	id := asInt(rows[0]["id"])
	if id <= 0 {
		return 0, ErrNotFound
	}
	c.cacheMapping(ctx, companyID, model, trimmed, id)
	return id, nil
}

// ResolveUUIDByID translates an Odoo integer ID back to its Polo legacy_uuid.
func (c *HTTPClient) ResolveUUIDByID(ctx context.Context, companyID int, model string, id int) (string, error) {
	if id <= 0 {
		return "", ErrNotFound
	}
	cacheKey := fmt.Sprintf("i2u:%d:%s:%d", companyID, model, id)
	redisKey := fmt.Sprintf("tenant:%d:idmap:i2u:%s:%d", companyID, model, id)
	if v, ok := c.idToUUID.Get(cacheKey); ok {
		if s, ok := v.(string); ok && s != "" {
			return s, nil
		}
	}
	if c.redisClient != nil {
		if raw, err := c.redisClient.Get(ctx, redisKey).Result(); err == nil && raw != "" {
			c.idToUUID.Set(cacheKey, raw, c.cacheTTL)
			return raw, nil
		}
	}

	rows, err := c.SearchRead(ctx, companyID, model, []any{[]any{"id", "=", id}}, SearchOptions{
		Fields: []string{"id", "legacy_uuid"},
		Limit:  1,
	})
	if err != nil {
		return "", err
	}
	if len(rows) == 0 {
		return "", ErrNotFound
	}
	u, _ := rows[0]["legacy_uuid"].(string)
	if u == "" {
		return strconv.Itoa(id), nil
	}
	c.cacheMapping(ctx, companyID, model, u, id)
	return u, nil
}

func (c *HTTPClient) cacheMapping(ctx context.Context, companyID int, model, legacyUUID string, id int) {
	u2i := fmt.Sprintf("u2i:%d:%s:%s", companyID, model, legacyUUID)
	i2u := fmt.Sprintf("i2u:%d:%s:%d", companyID, model, id)
	c.uuidToID.Set(u2i, id, c.cacheTTL)
	c.idToUUID.Set(i2u, legacyUUID, c.cacheTTL)
	if c.redisClient != nil {
		_ = c.redisClient.Set(ctx, fmt.Sprintf("tenant:%d:idmap:u2i:%s:%s", companyID, model, legacyUUID), strconv.Itoa(id), c.cacheTTL).Err()
		_ = c.redisClient.Set(ctx, fmt.Sprintf("tenant:%d:idmap:i2u:%s:%d", companyID, model, id), legacyUUID, c.cacheTTL).Err()
	}
}

// DefaultBooleanFields lists common Odoo boolean fields that should remain `false`
// rather than being normalized to `null`.
var DefaultBooleanFields = map[string]bool{
	"active":            true,
	"is_company":        true,
	"is_won":            true,
	"is_lost":           true,
	"is_system":         true,
	"is_admin":          true,
	"ai_opt_out":        true,
	"scope_all":         true,
	"passed":            true,
	"low_confidence":    true,
	"pinned":            true,
	"has_primary":       true,
	"auto_recording":    true,
	"allow_write_tools": true,
	"enabled":           true,
}

// NormalizeRecords converts Odoo ORM `false` sentinels for empty non-boolean fields into nil (`null` in JSON)
// and normalizes Odoo UTC datetime strings ("2026-08-01 14:30:00") into ISO 8601 ("2026-08-01T14:30:00Z").
func NormalizeRecords(records []map[string]any, boolFields map[string]bool) []map[string]any {
	if records == nil {
		return []map[string]any{}
	}
	out := make([]map[string]any, len(records))
	for i, rec := range records {
		out[i] = NormalizeRecord(rec, boolFields)
	}
	return out
}

// NormalizeRecord normalizes a single Odoo record map.
func NormalizeRecord(rec map[string]any, boolFields map[string]bool) map[string]any {
	if rec == nil {
		return nil
	}
	out := make(map[string]any, len(rec))
	for k, v := range rec {
		switch tv := v.(type) {
		case bool:
			if !tv && !isBoolField(k, boolFields) {
				out[k] = nil
			} else {
				out[k] = tv
			}
		case string:
			if iso, ok := parseOdooDatetime(tv); ok {
				out[k] = iso
			} else {
				out[k] = tv
			}
		case map[string]any:
			out[k] = NormalizeRecord(tv, boolFields)
		default:
			out[k] = v
		}
	}
	return out
}

func isBoolField(field string, custom map[string]bool) bool {
	if custom != nil && custom[field] {
		return true
	}
	if DefaultBooleanFields[field] {
		return true
	}
	return strings.HasPrefix(field, "is_") || strings.HasPrefix(field, "has_") || strings.HasPrefix(field, "can_")
}

func parseOdooDatetime(s string) (string, bool) {
	if len(s) != 19 || s[4] != '-' || s[7] != '-' || s[10] != ' ' || s[13] != ':' || s[16] != ':' {
		return "", false
	}
	t, err := time.Parse("2006-01-02 15:04:05", s)
	if err != nil {
		return "", false
	}
	return t.UTC().Format(time.RFC3339), true
}

func asInt(v any) int {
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

// lruCache is a thread-safe bounded TTL LRU cache.
type lruCache struct {
	mu      sync.Mutex
	maxSize int
	items   map[string]*list.Element
	order   *list.List
}

type lruEntry struct {
	key       string
	value     any
	expiresAt time.Time
}

func newLRUCache(maxSize int) *lruCache {
	return &lruCache{
		maxSize: maxSize,
		items:   make(map[string]*list.Element, maxSize),
		order:   list.New(),
	}
}

func (c *lruCache) Get(key string) (any, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[key]
	if !ok {
		return nil, false
	}
	entry := el.Value.(*lruEntry)
	if time.Now().After(entry.expiresAt) {
		c.order.Remove(el)
		delete(c.items, key)
		return nil, false
	}
	c.order.MoveToFront(el)
	return entry.value, true
}

func (c *lruCache) Set(key string, val any, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	exp := time.Now().Add(ttl)
	if el, ok := c.items[key]; ok {
		entry := el.Value.(*lruEntry)
		entry.value = val
		entry.expiresAt = exp
		c.order.MoveToFront(el)
		return
	}
	el := c.order.PushFront(&lruEntry{key: key, value: val, expiresAt: exp})
	c.items[key] = el
	if c.order.Len() > c.maxSize {
		tail := c.order.Back()
		if tail != nil {
			c.order.Remove(tail)
			delete(c.items, tail.Value.(*lruEntry).key)
		}
	}
}
