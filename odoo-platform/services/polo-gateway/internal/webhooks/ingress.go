package webhooks

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/config"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/metrics"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/odoo"
)

const (
	MaxWebhookBodyBytes = 4 << 20 // 4 MiB safety cap
	MaxReplaySkew       = 5 * time.Minute
	DedupTTL            = 7 * 24 * time.Hour
	secretHashPurpose   = "webhook-signing-secret-lookup-v1"
)

var tcpaStopKeywords = map[string]bool{
	"stop":        true,
	"stopall":     true,
	"unsubscribe": true,
	"end":         true,
	"quit":        true,
	"cancel":      true,
}

// DustOrgLookup resolves a webhook signing secret hash to a company ID & UUID.
type DustOrgLookup interface {
	LookupCompanyBySecretHash(ctx context.Context, secretHash string) (companyID int, companyUUID string, ok bool)
}

// OdooDustOrgLookup queries Odoo `polo.integration.config` for the org matching `dust_webhook_secret_hash`.
type OdooDustOrgLookup struct {
	Odoo odoo.Client
}

func (l *OdooDustOrgLookup) LookupCompanyBySecretHash(ctx context.Context, secretHash string) (int, string, bool) {
	if l == nil || l.Odoo == nil || strings.TrimSpace(secretHash) == "" {
		return 0, "", false
	}
	rows, err := l.Odoo.SearchRead(ctx, 0, "polo.integration.config", []any{
		[]any{"provider", "=", "dust"},
		[]any{"enabled", "=", true},
	}, odoo.SearchOptions{
		Fields: []string{"id", "company_id", "config_json"},
		Limit:  200,
	})
	if err != nil {
		return 0, "", false
	}
	for _, row := range rows {
		rawCfg, _ := row["config_json"].(string)
		if rawCfg == "" {
			continue
		}
		var parsed map[string]any
		if json.Unmarshal([]byte(rawCfg), &parsed) != nil {
			continue
		}
		storedHash := ""
		for _, k := range []string{"dust_webhook_secret_hash", "webhook_secret_hash", "secret_hash"} {
			if s, ok := parsed[k].(string); ok && strings.TrimSpace(s) != "" {
				storedHash = strings.TrimSpace(s)
				break
			}
		}
		if storedHash == "" {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(storedHash), []byte(secretHash)) == 1 {
			cid := extractOdooMany2OneID(row["company_id"])
			if cid <= 0 {
				continue
			}
			cuuid, _ := parsed["company_uuid"].(string)
			if cuuid == "" {
				if resolved, err := l.Odoo.ResolveUUIDByID(ctx, cid, "res.company", cid); err == nil {
					cuuid = resolved
				}
			}
			return cid, cuuid, true
		}
	}
	return 0, "", false
}

// IngressHandler processes all inbound external webhooks using strict raw-byte HMAC verification
// and native application/x-www-form-urlencoded parsing (SEC-04 remediation).
type IngressHandler struct {
	Config        *config.Config
	Odoo          odoo.Client
	Redis         *redis.Client
	Metrics       *metrics.Registry
	DustLookup    DustOrgLookup
	NowFn         func() time.Time
	TwilioCallMap map[string]string // optional callSessionId -> dial number map for TwiML

	dedupMu   sync.Mutex
	dedupSeen map[string]time.Time
}

// NewIngressHandler creates a configured webhook ingress handler.
func NewIngressHandler(cfg *config.Config, oc odoo.Client, rdb *redis.Client, reg *metrics.Registry) *IngressHandler {
	return &IngressHandler{
		Config:        cfg,
		Odoo:          oc,
		Redis:         rdb,
		Metrics:       reg,
		NowFn:         time.Now,
		TwilioCallMap: make(map[string]string),
		dedupSeen:     make(map[string]time.Time),
	}
}

// HashWebhookSigningSecret computes the deterministic keyed lookup hash matching
// packages/shared/src/utils/crypto.ts: HMAC-SHA256(key, "webhook-signing-secret-lookup-v1\0" || secret).
func HashWebhookSigningSecret(secret string, key []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(secretHashPurpose))
	mac.Write([]byte{0})
	mac.Write([]byte(secret))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyDustSignature verifies X-Dust-Signature: sha256=<hex> strictly over untouched raw bytes.
func VerifyDustSignature(rawBody []byte, signatureHeader, secret string) bool {
	if secret == "" || !strings.HasPrefix(signatureHeader, "sha256=") {
		return false
	}
	provided := strings.TrimPrefix(signatureHeader, "sha256=")
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(rawBody)
	expected := hex.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(expected), []byte(provided)) == 1
}

// VerifySvixSignature verifies Clerk Svix webhook headers (svix-id, svix-timestamp, svix-signature).
func VerifySvixSignature(rawBody []byte, svixID, svixTimestamp, svixSignature, secret string, now time.Time) bool {
	if svixID == "" || svixTimestamp == "" || svixSignature == "" || secret == "" {
		return false
	}
	ts, err := strconv.ParseInt(strings.TrimSpace(svixTimestamp), 10, 64)
	if err != nil {
		return false
	}
	if absDuration(now.Sub(time.Unix(ts, 0))) > MaxReplaySkew {
		return false
	}
	rawKey := strings.TrimPrefix(secret, "whsec_")
	keyBytes, err := base64.StdEncoding.DecodeString(rawKey)
	if err != nil {
		keyBytes = []byte(secret)
	}
	mac := hmac.New(sha256.New, keyBytes)
	mac.Write([]byte(svixID))
	mac.Write([]byte("."))
	mac.Write([]byte(svixTimestamp))
	mac.Write([]byte("."))
	mac.Write(rawBody)
	expected := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	for _, part := range strings.Fields(svixSignature) {
		if strings.HasPrefix(part, "v1,") {
			provided := strings.TrimPrefix(part, "v1,")
			if subtle.ConstantTimeCompare([]byte(expected), []byte(provided)) == 1 {
				return true
			}
		}
	}
	return false
}

// VerifySlackSignature verifies Slack's v0:<ts>:<rawBody> HMAC-SHA256 over exact raw wire bytes
// with a +/-5 minute replay window.
func VerifySlackSignature(rawBody []byte, timestampHeader, signatureHeader, signingSecret string, now time.Time) bool {
	if signingSecret == "" || timestampHeader == "" || !strings.HasPrefix(signatureHeader, "v0=") {
		return false
	}
	ts, err := strconv.ParseInt(strings.TrimSpace(timestampHeader), 10, 64)
	if err != nil {
		return false
	}
	if absDuration(now.Sub(time.Unix(ts, 0))) > MaxReplaySkew {
		return false
	}
	mac := hmac.New(sha256.New, []byte(signingSecret))
	mac.Write([]byte("v0:"))
	mac.Write([]byte(strings.TrimSpace(timestampHeader)))
	mac.Write([]byte(":"))
	mac.Write(rawBody)
	expected := "v0=" + hex.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(expected), []byte(strings.TrimSpace(signatureHeader))) == 1
}

// ComputeTwilioSignature computes Twilio's exact HMAC-SHA1 signature over fullURL + sorted form params.
func ComputeTwilioSignature(fullURL string, form url.Values, authToken string) string {
	keys := make([]string, 0, len(form))
	for k := range form {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(fullURL)
	for _, k := range keys {
		vals := form[k]
		for _, v := range vals {
			b.WriteString(k)
			b.WriteString(v)
		}
	}
	mac := hmac.New(sha1.New, []byte(authToken))
	mac.Write([]byte(b.String()))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// VerifyTwilioSignature unconditionally verifies X-Twilio-Signature (rejecting empty/missing headers!).
func VerifyTwilioSignature(fullURL string, form url.Values, signatureHeader, authToken string) bool {
	if authToken == "" || strings.TrimSpace(signatureHeader) == "" {
		return false
	}
	expected := ComputeTwilioSignature(fullURL, form, authToken)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(strings.TrimSpace(signatureHeader))) == 1
}

// VerifyZoomSignature verifies x-zm-signature: v0=<hex(HMAC-SHA256(secret, "v0:<ts>:" + rawBody))>
// over raw bytes with strict +/-5 minute MaxReplaySkew enforcement.
func VerifyZoomSignature(rawBody []byte, timestampHeader, signatureHeader, secret string, now time.Time) bool {
	if secret == "" || strings.TrimSpace(timestampHeader) == "" || !strings.HasPrefix(signatureHeader, "v0=") {
		return false
	}
	ts, err := strconv.ParseInt(strings.TrimSpace(timestampHeader), 10, 64)
	if err != nil {
		return false
	}
	if absDuration(now.Sub(time.Unix(ts, 0))) > MaxReplaySkew {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("v0:"))
	mac.Write([]byte(strings.TrimSpace(timestampHeader)))
	mac.Write([]byte(":"))
	mac.Write(rawBody)
	expected := "v0=" + hex.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(expected), []byte(strings.TrimSpace(signatureHeader))) == 1
}

// ComputeHubSpotV3Signature computes HubSpot's canonical v3 signature:
// base64(HMAC-SHA256(clientSecret, METHOD + fullURI + rawBody + timestamp)).
func ComputeHubSpotV3Signature(method, fullURI string, rawBody []byte, timestampHeader, clientSecret string) string {
	mac := hmac.New(sha256.New, []byte(clientSecret))
	mac.Write([]byte(strings.ToUpper(method)))
	mac.Write([]byte(fullURI))
	mac.Write(rawBody)
	mac.Write([]byte(strings.TrimSpace(timestampHeader)))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// VerifyHubSpotV3Signature verifies X-HubSpot-Signature-v3 with strict +/-5 minute replay window
// over epoch millisecond X-HubSpot-Request-Timestamp.
func VerifyHubSpotV3Signature(method, fullURI string, rawBody []byte, timestampHeader, signatureHeader, clientSecret string, now time.Time) bool {
	if clientSecret == "" || strings.TrimSpace(timestampHeader) == "" || strings.TrimSpace(signatureHeader) == "" {
		return false
	}
	tsMs, err := strconv.ParseInt(strings.TrimSpace(timestampHeader), 10, 64)
	if err != nil || tsMs <= 0 {
		return false
	}
	if absDuration(now.Sub(time.UnixMilli(tsMs))) > MaxReplaySkew {
		return false
	}
	expected := ComputeHubSpotV3Signature(method, fullURI, rawBody, timestampHeader, clientSecret)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(strings.TrimSpace(signatureHeader))) == 1
}

// VerifyDocuSignSignature verifies X-DocuSign-Signature-1: base64(HMAC-SHA256(secret, rawBody)) over raw bytes.
func VerifyDocuSignSignature(rawBody []byte, signatureHeader, secret string) bool {
	if secret == "" || strings.TrimSpace(signatureHeader) == "" {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(rawBody)
	expected := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(expected), []byte(strings.TrimSpace(signatureHeader))) == 1
}

// HandleDustWebhook processes POST /webhooks/dust with raw-body HMAC-SHA256, replay window,
// Redis NX dedup, secret_hash org lookup, and payload org verification.
func (h *IngressHandler) HandleDustWebhook(w http.ResponseWriter, r *http.Request) {
	secret := h.Config.DustWebhookSecret
	if secret == "" {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "DUST_WEBHOOK_SECRET not configured"})
		return
	}

	rawBody, err := readRawBody(r)
	if err != nil {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusBadRequest, map[string]any{"error": "failed to read webhook body"})
		return
	}

	eventID := strings.TrimSpace(r.Header.Get("X-Dust-Event-Id"))
	if eventID == "" {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusBadRequest, map[string]any{"error": "x-dust-event-id header required"})
		return
	}

	tsRaw := strings.TrimSpace(r.Header.Get("X-Dust-Timestamp"))
	tsMs, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil || tsRaw == "" {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusBadRequest, map[string]any{"error": "x-dust-timestamp header required (epoch ms)"})
		return
	}
	if absDuration(h.NowFn().Sub(time.UnixMilli(tsMs))) > MaxReplaySkew {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusUnauthorized, map[string]any{"error": "Webhook timestamp outside +/-5m replay window"})
		return
	}

	sig := strings.TrimSpace(r.Header.Get("X-Dust-Signature"))
	if !VerifyDustSignature(rawBody, sig, secret) {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusUnauthorized, map[string]any{"error": "Invalid X-Dust-Signature"})
		return
	}

	isNew, dedupErr := h.dedupEvent(r.Context(), "dust:"+eventID)
	if dedupErr != nil {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "Webhook dedup backend unavailable"})
		return
	}
	if !isNew {
		h.recordValid()
		writeWebhookJSON(w, http.StatusOK, map[string]any{"ok": true, "duplicate": true})
		return
	}

	var payload map[string]any
	if len(rawBody) > 0 {
		if err := json.Unmarshal(rawBody, &payload); err != nil {
			h.recordInvalid()
			writeWebhookJSON(w, http.StatusBadRequest, map[string]any{"error": "Malformed JSON payload"})
			return
		}
	} else {
		payload = map[string]any{}
	}

	companyID := 1
	companyUUID := ""
	keyMaterial := h.Config.IntegrationTokenKey
	if keyMaterial == "" {
		keyMaterial = h.Config.AppSecret
	}
	if keyMaterial != "" && h.DustLookup != nil {
		secretHash := HashWebhookSigningSecret(secret, []byte(keyMaterial))
		if cid, cuuid, ok := h.DustLookup.LookupCompanyBySecretHash(r.Context(), secretHash); ok {
			companyID = cid
			companyUUID = cuuid
		} else if h.Config.IsProduction() {
			h.recordInvalid()
			writeWebhookJSON(w, http.StatusNotFound, map[string]any{"error": "Org not found for webhook subscription secret_hash"})
			return
		}
	}

	payloadOrg := extractDustPayloadOrg(payload)
	if companyUUID != "" {
		if payloadOrg == "" {
			h.recordInvalid()
			writeWebhookJSON(w, http.StatusBadRequest, map[string]any{"error": "Webhook payload org metadata required"})
			return
		}
		if payloadOrg != companyUUID {
			h.recordInvalid()
			writeWebhookJSON(w, http.StatusForbidden, map[string]any{"error": "Webhook payload org metadata does not match subscription"})
			return
		}
	}

	if h.Odoo != nil {
		eventType := strings.TrimSpace(r.Header.Get("X-Dust-Event"))
		if eventType == "" {
			eventType = "unknown"
		}
		_, _ = h.Odoo.Create(r.Context(), companyID, "polo.sync.event", map[string]any{
			"source":       "dust.webhook",
			"event_type":   eventType,
			"payload_json": string(rawBody),
			"status":       "received",
		})
	}

	h.recordValid()
	writeWebhookJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// HandleClerkWebhook processes POST /webhooks/clerk using Svix HMAC-SHA256 over raw body bytes.
func (h *IngressHandler) HandleClerkWebhook(w http.ResponseWriter, r *http.Request) {
	secret := h.Config.ClerkWebhookSecret
	if secret == "" {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "CLERK_WEBHOOK_SECRET not configured"})
		return
	}
	rawBody, err := readRawBody(r)
	if err != nil {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusBadRequest, map[string]any{"error": "failed to read body"})
		return
	}
	svixID := r.Header.Get("svix-id")
	svixTS := r.Header.Get("svix-timestamp")
	svixSig := r.Header.Get("svix-signature")
	if !VerifySvixSignature(rawBody, svixID, svixTS, svixSig, secret, h.NowFn()) {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusUnauthorized, map[string]any{"error": "Invalid Svix signature"})
		return
	}

	var event struct {
		Type string         `json:"type"`
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(rawBody, &event); err != nil {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid JSON body"})
		return
	}

	// Never delete tenant data on organization.deleted — mark audit/sync event only.
	if h.Odoo != nil {
		clerkOrgID := extractClerkOrgID(event.Data)
		companyID := h.resolveCompanyByClerkOrg(r.Context(), clerkOrgID)
		h.persistSyncEvent(r.Context(), companyID, "clerk.webhook", event.Type, string(rawBody))
	}

	h.recordValid()
	writeWebhookJSON(w, http.StatusOK, map[string]any{"ok": true, "type": event.Type})
}

// HandleSlackEvents processes POST /api/v1/integrations/slack/events using raw-byte v0 HMAC-SHA256.
func (h *IngressHandler) HandleSlackEvents(w http.ResponseWriter, r *http.Request) {
	secret := h.Config.SlackSigningSecret
	if secret == "" {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "SLACK_SIGNING_SECRET not configured"})
		return
	}
	rawBody, err := readRawBody(r)
	if err != nil {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusBadRequest, map[string]any{"error": "failed to read body"})
		return
	}
	ts := r.Header.Get("X-Slack-Request-Timestamp")
	sig := r.Header.Get("X-Slack-Signature")
	if !VerifySlackSignature(rawBody, ts, sig, secret, h.NowFn()) {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusUnauthorized, map[string]any{"error": "Invalid X-Slack-Signature"})
		return
	}

	var payload map[string]any
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid JSON payload"})
		return
	}

	h.recordValid()
	if payload["type"] == "url_verification" {
		writeWebhookJSON(w, http.StatusOK, map[string]any{"challenge": payload["challenge"]})
		return
	}
	if h.Odoo != nil {
		teamID, _ := payload["team_id"].(string)
		eventType, _ := payload["type"].(string)
		if evMap, ok := payload["event"].(map[string]any); ok {
			if t, ok := evMap["type"].(string); ok && t != "" {
				eventType = t
			}
		}
		companyID := h.resolveWebhookCompanyID(r.Context(), "slack", "team_id", teamID)
		h.persistSyncEvent(r.Context(), companyID, "slack.events", eventType, string(rawBody))
	}
	writeWebhookJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// HandleSlackCommands processes POST /api/v1/integrations/slack/commands (form-urlencoded + raw-byte HMAC).
func (h *IngressHandler) HandleSlackCommands(w http.ResponseWriter, r *http.Request) {
	secret := h.Config.SlackSigningSecret
	if secret == "" {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "SLACK_SIGNING_SECRET not configured"})
		return
	}
	rawBody, err := readRawBody(r)
	if err != nil {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusBadRequest, map[string]any{"error": "failed to read body"})
		return
	}
	ts := r.Header.Get("X-Slack-Request-Timestamp")
	sig := r.Header.Get("X-Slack-Signature")
	if !VerifySlackSignature(rawBody, ts, sig, secret, h.NowFn()) {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusUnauthorized, map[string]any{"error": "Invalid X-Slack-Signature"})
		return
	}

	form, err := url.ParseQuery(string(rawBody))
	if err != nil {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid form-urlencoded body"})
		return
	}
	cmd := strings.TrimSpace(form.Get("command"))
	text := strings.TrimSpace(form.Get("text"))

	if h.Odoo != nil {
		teamID := strings.TrimSpace(form.Get("team_id"))
		companyID := h.resolveWebhookCompanyID(r.Context(), "slack", "team_id", teamID)
		evType := "slash_command"
		if cmd != "" {
			evType = "slash_command:" + cmd
		}
		h.persistSyncEvent(r.Context(), companyID, "slack.commands", evType, formToJSON(form))
	}

	h.recordValid()
	writeWebhookJSON(w, http.StatusOK, map[string]any{
		"response_type": "ephemeral",
		"text":          fmt.Sprintf("Polo PreSales received %s %q", cmd, text),
	})
}

// HandleTwilioInbound processes POST /api/v1/integrations/twilio/webhook/inbound (form-urlencoded + unconditional HMAC-SHA1).
func (h *IngressHandler) HandleTwilioInbound(w http.ResponseWriter, r *http.Request) {
	form, ok := h.verifyTwilioRequest(w, r)
	if !ok {
		return
	}
	from := strings.TrimSpace(form.Get("From"))
	body := strings.ToLower(strings.TrimSpace(form.Get("Body")))
	optedOut := tcpaStopKeywords[body]

	if h.Odoo != nil {
		companyID := h.resolveWebhookCompanyID(r.Context(), "twilio", "account_sid", strings.TrimSpace(form.Get("AccountSid")))
		if optedOut && from != "" {
			_, _ = h.Odoo.Create(r.Context(), companyID, "polo.sms.consent", map[string]any{
				"phone_e164": from,
				"opted_in":   false,
				"source":     "inbound_stop",
			})
		}
		_, _ = h.Odoo.Create(r.Context(), companyID, "polo.sms.message", map[string]any{
			"direction":   "inbound",
			"from_number": from,
			"to_number":   form.Get("To"),
			"body":        form.Get("Body"),
			"status":      "received",
		})
		h.persistSyncEvent(r.Context(), companyID, "twilio.inbound", "sms.received", formToJSON(form))
	}

	h.recordValid()
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if optedOut {
		_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><Response><Message>You have been unsubscribed from Polo SMS alerts.</Message></Response>`))
		return
	}
	_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><Response></Response>`))
}

// HandleTwilioStatus processes POST /api/v1/integrations/twilio/webhook/status (form-urlencoded + unconditional HMAC-SHA1).
func (h *IngressHandler) HandleTwilioStatus(w http.ResponseWriter, r *http.Request) {
	form, ok := h.verifyTwilioRequest(w, r)
	if !ok {
		return
	}
	if h.Odoo != nil {
		companyID := h.resolveWebhookCompanyID(r.Context(), "twilio", "account_sid", strings.TrimSpace(form.Get("AccountSid")))
		evType := strings.TrimSpace(form.Get("MessageStatus"))
		if evType == "" {
			evType = strings.TrimSpace(form.Get("CallStatus"))
		}
		if evType == "" {
			evType = "status.callback"
		}
		h.persistSyncEvent(r.Context(), companyID, "twilio.status", evType, formToJSON(form))
	}
	h.recordValid()
	writeWebhookJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"messageSid": form.Get("MessageSid"),
		"status":     form.Get("MessageStatus"),
	})
}

// HandleTwilioVoiceTwiML processes POST /api/v1/integrations/twilio-voice/twiml/{callSessionId}.
// Fixes SEC-04: UNCONDITIONALLY enforces X-Twilio-Signature (rejects missing header with 401!)
// and returns real <Response><Dial record="record-from-answer-dual"> TwiML XML!
func (h *IngressHandler) HandleTwilioVoiceTwiML(w http.ResponseWriter, r *http.Request) {
	form, ok := h.verifyTwilioRequest(w, r)
	if !ok {
		return
	}
	callSessionID := chi.URLParam(r, "callSessionId")
	dialTarget := strings.TrimSpace(form.Get("To"))
	if mapped, exists := h.TwilioCallMap[callSessionID]; exists && mapped != "" {
		dialTarget = mapped
	}
	if dialTarget == "" {
		dialTarget = "+10000000000"
	}

	if h.Odoo != nil {
		companyID := h.resolveWebhookCompanyID(r.Context(), "twilio", "account_sid", strings.TrimSpace(form.Get("AccountSid")))
		h.persistSyncEvent(r.Context(), companyID, "twilio.voice", "voice.twiml", formToJSON(form))
	}

	type dialNumber struct {
		XMLName xml.Name `xml:"Number"`
		Value   string   `xml:",chardata"`
	}
	type dialElem struct {
		XMLName xml.Name   `xml:"Dial"`
		Record  string     `xml:"record,attr"`
		Number  dialNumber `xml:"Number"`
	}
	type twimlResponse struct {
		XMLName xml.Name `xml:"Response"`
		Dial    dialElem `xml:"Dial"`
	}

	out, _ := xml.Marshal(twimlResponse{
		Dial: dialElem{
			Record: "record-from-answer-dual",
			Number: dialNumber{Value: dialTarget},
		},
	})

	h.recordValid()
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(xml.Header))
	_, _ = w.Write(out)
}

func (h *IngressHandler) verifyTwilioRequest(w http.ResponseWriter, r *http.Request) (url.Values, bool) {
	token := h.Config.TwilioAuthToken
	if token == "" {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "TWILIO_AUTH_TOKEN not configured"})
		return nil, false
	}
	rawBody, err := readRawBody(r)
	if err != nil {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusBadRequest, map[string]any{"error": "failed to read Twilio body"})
		return nil, false
	}
	form, err := url.ParseQuery(string(rawBody))
	if err != nil {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid application/x-www-form-urlencoded payload"})
		return nil, false
	}
	sig := strings.TrimSpace(r.Header.Get("X-Twilio-Signature"))
	if sig == "" {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusUnauthorized, map[string]any{"error": "Missing X-Twilio-Signature header"})
		return nil, false
	}

	fullURL := reconstructRequestURL(r, h.Config.PublicBaseURL)
	if !VerifyTwilioSignature(fullURL, form, sig, token) {
		// Also test request-local URL if reverse proxy scheme/host differs from PublicBaseURL
		localURL := reconstructLocalURL(r)
		if localURL == fullURL || !VerifyTwilioSignature(localURL, form, sig, token) {
			h.recordInvalid()
			writeWebhookJSON(w, http.StatusUnauthorized, map[string]any{"error": "Invalid X-Twilio-Signature"})
			return nil, false
		}
	}
	return form, true
}

// HandleZoomWebhook processes POST /api/v1/integrations/zoom/webhook with raw-byte x-zm-signature HMAC-SHA256,
// +/-5m replay protection, and endpoint.url_validation challenge response.
func (h *IngressHandler) HandleZoomWebhook(w http.ResponseWriter, r *http.Request) {
	secret := h.Config.ZoomWebhookSecret
	if secret == "" {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "ZOOM_WEBHOOK_SECRET not configured"})
		return
	}
	rawBody, err := readRawBody(r)
	if err != nil {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusBadRequest, map[string]any{"error": "failed to read body"})
		return
	}
	ts := r.Header.Get("x-zm-request-timestamp")
	sig := r.Header.Get("x-zm-signature")
	if !VerifyZoomSignature(rawBody, ts, sig, secret, h.NowFn()) {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusUnauthorized, map[string]any{"error": "Invalid or expired x-zm-signature"})
		return
	}

	var payload struct {
		Event   string `json:"event"`
		Payload struct {
			PlainToken string `json:"plainToken"`
			AccountID  string `json:"account_id"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid JSON body"})
		return
	}

	h.recordValid()
	if payload.Event == "endpoint.url_validation" && payload.Payload.PlainToken != "" {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(payload.Payload.PlainToken))
		writeWebhookJSON(w, http.StatusOK, map[string]any{
			"plainToken":     payload.Payload.PlainToken,
			"encryptedToken": hex.EncodeToString(mac.Sum(nil)),
		})
		return
	}
	if h.Odoo != nil {
		companyID := h.resolveWebhookCompanyID(r.Context(), "zoom", "account_id", payload.Payload.AccountID)
		h.persistSyncEvent(r.Context(), companyID, "zoom.webhook", payload.Event, string(rawBody))
	}
	writeWebhookJSON(w, http.StatusOK, map[string]any{"ok": true, "event": payload.Event})
}

// HandleMicrosoftGraphWebhook handles BOTH GET and POST for /api/v1/integrations/teams/webhook,
// /api/v1/integrations/microsoft/webhook, and /api/v1/integrations/microsoft/webhook/notifications.
// Fixes Microsoft Graph POST ?validationToken=... handshake bug and enforces constant-time clientState check.
func (h *IngressHandler) HandleMicrosoftGraphWebhook(w http.ResponseWriter, r *http.Request) {
	if token := r.URL.Query().Get("validationToken"); token != "" {
		h.recordValid()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(token))
		return
	}

	rawBody, err := readRawBody(r)
	if err != nil {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusBadRequest, map[string]any{"error": "failed to read body"})
		return
	}
	var notif struct {
		Value []struct {
			SubscriptionID string `json:"subscriptionId"`
			ClientState    string `json:"clientState"`
			ChangeType     string `json:"changeType"`
			Resource       string `json:"resource"`
		} `json:"value"`
	}
	if err := json.Unmarshal(rawBody, &notif); err != nil {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid Graph notification JSON"})
		return
	}
	expectedState := h.Config.GraphClientState
	if expectedState == "" {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "GRAPH_CLIENT_STATE not configured"})
		return
	}
	if len(notif.Value) == 0 {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusBadRequest, map[string]any{"error": "Empty Graph notification batch"})
		return
	}
	for _, item := range notif.Value {
		if subtle.ConstantTimeCompare([]byte(item.ClientState), []byte(expectedState)) != 1 {
			h.recordInvalid()
			writeWebhookJSON(w, http.StatusUnauthorized, map[string]any{"error": "Invalid Microsoft Graph clientState"})
			return
		}
	}

	if h.Odoo != nil {
		subID := notif.Value[0].SubscriptionID
		companyID := h.resolveCompanyByGraphSubscription(r.Context(), subID)
		evType := notif.Value[0].ChangeType
		if evType == "" {
			evType = "graph.notification"
		}
		h.persistSyncEvent(r.Context(), companyID, "microsoft.graph", evType, string(rawBody))
	}

	h.recordValid()
	writeWebhookJSON(w, http.StatusAccepted, map[string]any{"ok": true, "received": len(notif.Value)})
}

// HandleDocuSignWebhook processes POST /api/v1/integrations/docusign/webhook using raw-byte X-DocuSign-Signature-1.
func (h *IngressHandler) HandleDocuSignWebhook(w http.ResponseWriter, r *http.Request) {
	secret := h.Config.DocuSignWebhookSecret
	if secret == "" {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "DOCUSIGN_WEBHOOK_SECRET not configured"})
		return
	}
	rawBody, err := readRawBody(r)
	if err != nil {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusBadRequest, map[string]any{"error": "failed to read body"})
		return
	}
	sig := r.Header.Get("X-DocuSign-Signature-1")
	if !VerifyDocuSignSignature(rawBody, sig, secret) {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusUnauthorized, map[string]any{"error": "Invalid X-DocuSign-Signature-1"})
		return
	}

	var payload map[string]any
	_ = json.Unmarshal(rawBody, &payload)

	if h.Odoo != nil {
		evType, _ := payload["event"].(string)
		if evType == "" {
			evType = "envelope.event"
		}
		envID, _ := payload["envelopeId"].(string)
		if envID == "" {
			if data, ok := payload["data"].(map[string]any); ok {
				envID, _ = data["envelopeId"].(string)
			}
		}
		companyID := h.resolveCompanyByDocuSignEnvelope(r.Context(), envID)
		h.persistSyncEvent(r.Context(), companyID, "docusign.webhook", evType, string(rawBody))
	}

	h.recordValid()
	writeWebhookJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// HandleHubSpotWebhook processes POST /api/v1/integrations/hubspot/webhook with real X-HubSpot-Signature-v3
// HMAC-SHA256 verification (method + uri + rawBody + timestamp) and +/-5 minute replay window.
func (h *IngressHandler) HandleHubSpotWebhook(w http.ResponseWriter, r *http.Request) {
	secret := h.Config.HubSpotClientSecret
	if secret == "" {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "HUBSPOT_CLIENT_SECRET not configured"})
		return
	}
	rawBody, err := readRawBody(r)
	if err != nil {
		h.recordInvalid()
		writeWebhookJSON(w, http.StatusBadRequest, map[string]any{"error": "failed to read body"})
		return
	}
	ts := strings.TrimSpace(r.Header.Get("X-HubSpot-Request-Timestamp"))
	sig := strings.TrimSpace(r.Header.Get("X-HubSpot-Signature-v3"))
	now := h.NowFn()

	fullURL := reconstructRequestURL(r, h.Config.PublicBaseURL)
	if !VerifyHubSpotV3Signature(r.Method, fullURL, rawBody, ts, sig, secret, now) {
		localURL := reconstructLocalURL(r)
		if localURL == fullURL || !VerifyHubSpotV3Signature(r.Method, localURL, rawBody, ts, sig, secret, now) {
			h.recordInvalid()
			writeWebhookJSON(w, http.StatusUnauthorized, map[string]any{"error": "Invalid or expired X-HubSpot-Signature-v3"})
			return
		}
	}

	var rawParsed any
	if len(rawBody) > 0 {
		if err := json.Unmarshal(rawBody, &rawParsed); err != nil {
			h.recordInvalid()
			writeWebhookJSON(w, http.StatusBadRequest, map[string]any{"error": "Malformed HubSpot JSON payload"})
			return
		}
	}

	portalID := ""
	eventType := "hubspot.event"
	eventCount := 1
	switch tv := rawParsed.(type) {
	case []any:
		eventCount = len(tv)
		if len(tv) > 0 {
			if first, ok := tv[0].(map[string]any); ok {
				if st, ok := first["subscriptionType"].(string); ok && st != "" {
					eventType = st
				}
				if pid, ok := first["portalId"]; ok && pid != nil {
					portalID = fmt.Sprint(pid)
				}
			}
		}
	case map[string]any:
		if st, ok := tv["subscriptionType"].(string); ok && st != "" {
			eventType = st
		}
		if pid, ok := tv["portalId"]; ok && pid != nil {
			portalID = fmt.Sprint(pid)
		}
	}

	if h.Odoo != nil {
		companyID := h.resolveWebhookCompanyID(r.Context(), "hubspot", "portal_id", portalID)
		payloadStr := string(rawBody)
		if len(rawBody) == 0 {
			payloadStr = "{}"
		}
		h.persistSyncEvent(r.Context(), companyID, "hubspot.webhook", eventType, payloadStr)
	}

	h.recordValid()
	writeWebhookJSON(w, http.StatusOK, map[string]any{"ok": true, "received": eventCount, "eventType": eventType})
}

func (h *IngressHandler) dedupEvent(ctx context.Context, key string) (bool, error) {
	if h.Redis != nil {
		ok, err := h.Redis.SetNX(ctx, "polo:dedup:"+key, "1", DedupTTL).Result()
		if err == nil {
			return ok, nil
		}
		if h.Config.IsProduction() {
			return false, err
		}
	}
	h.dedupMu.Lock()
	defer h.dedupMu.Unlock()
	now := h.NowFn()
	if len(h.dedupSeen) > 10_000 {
		for k, exp := range h.dedupSeen {
			if exp.Before(now) {
				delete(h.dedupSeen, k)
			}
		}
	}
	if exp, exists := h.dedupSeen[key]; exists && exp.After(now) {
		return false, nil
	}
	h.dedupSeen[key] = now.Add(DedupTTL)
	return true, nil
}

func (h *IngressHandler) recordValid() {
	if h.Metrics != nil {
		h.Metrics.IncWebhookIn(true)
	}
}

func (h *IngressHandler) recordInvalid() {
	if h.Metrics != nil {
		h.Metrics.IncWebhookIn(false)
	}
}

func readRawBody(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	return io.ReadAll(io.LimitReader(r.Body, MaxWebhookBodyBytes))
}

func reconstructRequestURL(r *http.Request, publicBase string) string {
	if publicBase != "" {
		return strings.TrimRight(publicBase, "/") + r.URL.RequestURI()
	}
	return reconstructLocalURL(r)
}

func reconstructLocalURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host + r.URL.RequestURI()
}

func extractDustPayloadOrg(payload map[string]any) string {
	tryKeys := func(m map[string]any) string {
		if m == nil {
			return ""
		}
		for _, k := range []string{"orgId", "org_id", "clerkOrg", "clerk_org", "companyUuid", "company_uuid"} {
			if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
		return ""
	}
	if v := tryKeys(payload); v != "" {
		return v
	}
	if meta, _ := payload["metadata"].(map[string]any); meta != nil {
		if v := tryKeys(meta); v != "" {
			return v
		}
	}
	if data, _ := payload["data"].(map[string]any); data != nil {
		if v := tryKeys(data); v != "" {
			return v
		}
		if dm, _ := data["metadata"].(map[string]any); dm != nil {
			if v := tryKeys(dm); v != "" {
				return v
			}
		}
	}
	return ""
}

func absDuration(d time.Duration) time.Duration {
	return time.Duration(math.Abs(float64(d)))
}

func writeWebhookJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (h *IngressHandler) persistSyncEvent(ctx context.Context, companyID int, source, eventType, payloadJSON string) {
	if h.Odoo == nil {
		return
	}
	if companyID <= 0 {
		companyID = 1
	}
	if strings.TrimSpace(eventType) == "" {
		eventType = "unknown"
	}
	if strings.TrimSpace(payloadJSON) == "" || !json.Valid([]byte(payloadJSON)) {
		b, _ := json.Marshal(map[string]any{"raw": payloadJSON})
		payloadJSON = string(b)
	}
	_, _ = h.Odoo.Create(ctx, companyID, "polo.sync.event", map[string]any{
		"source":       source,
		"event_type":   eventType,
		"payload_json": payloadJSON,
		"status":       "received",
		"legacy_uuid":  uuid.NewString(),
	})
}

func (h *IngressHandler) resolveWebhookCompanyID(ctx context.Context, provider, cfgKey, externalVal string) int {
	if h.Odoo == nil {
		return 1
	}
	rows, err := h.Odoo.SearchRead(ctx, 0, "polo.integration.config", []any{
		[]any{"provider", "=", provider},
		[]any{"enabled", "=", true},
	}, odoo.SearchOptions{
		Fields: []string{"id", "company_id", "config_json"},
		Limit:  200,
	})
	if err != nil || len(rows) == 0 {
		return 1
	}
	if externalVal != "" && cfgKey != "" {
		for _, row := range rows {
			rawCfg, _ := row["config_json"].(string)
			var parsed map[string]any
			if rawCfg != "" && json.Unmarshal([]byte(rawCfg), &parsed) == nil {
				if v, ok := parsed[cfgKey]; ok && fmt.Sprint(v) == externalVal {
					if cid := extractOdooMany2OneID(row["company_id"]); cid > 0 {
						return cid
					}
				}
			}
		}
	}
	if cid := extractOdooMany2OneID(rows[0]["company_id"]); cid > 0 {
		return cid
	}
	return 1
}

func (h *IngressHandler) resolveCompanyByClerkOrg(ctx context.Context, clerkOrgID string) int {
	if h.Odoo == nil || clerkOrgID == "" {
		return 1
	}
	rows, err := h.Odoo.SearchRead(ctx, 0, "res.company", []any{
		[]any{"clerk_org_id", "=", clerkOrgID},
	}, odoo.SearchOptions{
		Fields: []string{"id"},
		Limit:  1,
	})
	if err == nil && len(rows) > 0 {
		if cid := extractOdooMany2OneID(rows[0]["id"]); cid > 0 {
			return cid
		}
	}
	return 1
}

func (h *IngressHandler) resolveCompanyByGraphSubscription(ctx context.Context, subscriptionID string) int {
	if h.Odoo == nil {
		return 1
	}
	if subscriptionID != "" {
		rows, err := h.Odoo.SearchRead(ctx, 0, "polo.graph.subscription", []any{
			[]any{"subscription_id", "=", subscriptionID},
		}, odoo.SearchOptions{
			Fields: []string{"id", "company_id"},
			Limit:  1,
		})
		if err == nil && len(rows) > 0 {
			if cid := extractOdooMany2OneID(rows[0]["company_id"]); cid > 0 {
				return cid
			}
		}
	}
	return h.resolveWebhookCompanyID(ctx, "microsoft_graph", "subscription_id", subscriptionID)
}

func (h *IngressHandler) resolveCompanyByDocuSignEnvelope(ctx context.Context, envelopeID string) int {
	if h.Odoo == nil {
		return 1
	}
	if envelopeID != "" {
		rows, err := h.Odoo.SearchRead(ctx, 0, "polo.signature.request", []any{
			[]any{"docusign_envelope_id", "=", envelopeID},
		}, odoo.SearchOptions{
			Fields: []string{"id", "company_id"},
			Limit:  1,
		})
		if err == nil && len(rows) > 0 {
			if cid := extractOdooMany2OneID(rows[0]["company_id"]); cid > 0 {
				return cid
			}
		}
	}
	return h.resolveWebhookCompanyID(ctx, "docusign", "", "")
}

func extractClerkOrgID(data map[string]any) string {
	if data == nil {
		return ""
	}
	if org, ok := data["organization"].(map[string]any); ok {
		if id, ok := org["id"].(string); ok && strings.TrimSpace(id) != "" {
			return strings.TrimSpace(id)
		}
	}
	for _, k := range []string{"org_id", "organization_id", "id"} {
		if s, ok := data[k].(string); ok && strings.HasPrefix(strings.TrimSpace(s), "org_") {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func formToJSON(form url.Values) string {
	m := make(map[string]any, len(form))
	for k, vals := range form {
		if len(vals) == 1 {
			m[k] = vals[0]
		} else {
			m[k] = vals
		}
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func extractOdooMany2OneID(v any) int {
	switch tv := v.(type) {
	case int:
		return tv
	case int64:
		return int(tv)
	case float64:
		return int(tv)
	case []any:
		if len(tv) > 0 {
			return extractOdooMany2OneID(tv[0])
		}
	}
	return 0
}
