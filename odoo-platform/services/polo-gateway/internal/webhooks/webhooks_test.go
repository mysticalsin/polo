package webhooks

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/config"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/metrics"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/odoo"
)

func hmacSHA256Hex(secret string, data []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil))
}

func TestSEC04_RawBodyHMAC_AllInboundWebhooks(t *testing.T) {
	now := time.Date(2026, 12, 4, 20, 0, 0, 0, time.UTC)
	svixKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))

	cfg := &config.Config{
		Environment:           "test",
		PublicBaseURL:         "https://api.polo.test",
		DustWebhookSecret:     "whsec_dust_secret_test_value_1234567890",
		ClerkWebhookSecret:    "whsec_" + svixKey,
		SlackSigningSecret:    "slack_signing_secret_test_123456",
		TwilioAuthToken:       "twilio_auth_token_test_123456",
		ZoomWebhookSecret:     "zoom_webhook_secret_test_123456",
		DocuSignWebhookSecret: "docusign_connect_secret_test_123456",
		GraphClientState:      "graph_client_state_secret_xyz",
	}

	h := NewIngressHandler(cfg, nil, nil, metrics.NewRegistry())
	h.NowFn = func() time.Time { return now }
	h.TwilioCallMap["call-42"] = "+33612345678"

	r := chi.NewRouter()
	r.Post("/webhooks/dust", h.HandleDustWebhook)
	r.Post("/webhooks/clerk", h.HandleClerkWebhook)
	r.Post("/api/v1/integrations/slack/events", h.HandleSlackEvents)
	r.Post("/api/v1/integrations/slack/commands", h.HandleSlackCommands)
	r.Post("/api/v1/integrations/twilio/webhook/inbound", h.HandleTwilioInbound)
	r.Post("/api/v1/integrations/twilio/webhook/status", h.HandleTwilioStatus)
	r.Post("/api/v1/integrations/twilio-voice/twiml/{callSessionId}", h.HandleTwilioVoiceTwiML)
	r.Post("/api/v1/integrations/zoom/webhook", h.HandleZoomWebhook)
	r.Get("/api/v1/integrations/teams/webhook", h.HandleMicrosoftGraphWebhook)
	r.Post("/api/v1/integrations/teams/webhook", h.HandleMicrosoftGraphWebhook)
	r.Post("/api/v1/integrations/microsoft/webhook/notifications", h.HandleMicrosoftGraphWebhook)
	r.Post("/api/v1/integrations/docusign/webhook", h.HandleDocuSignWebhook)

	// 1. Dust: valid raw body (with non-canonical whitespace!), tampered body, missing sig, dedup
	dustBody := []byte(`{  "orgId" : "org-1",  "event" : "document.upserted"  }`)
	dustSig := "sha256=" + hmacSHA256Hex(cfg.DustWebhookSecret, dustBody)
	reqDust := httptest.NewRequest(http.MethodPost, "/webhooks/dust", strings.NewReader(string(dustBody)))
	reqDust.Header.Set("X-Dust-Event-Id", "evt-1")
	reqDust.Header.Set("X-Dust-Timestamp", strconv.FormatInt(now.UnixMilli(), 10))
	reqDust.Header.Set("X-Dust-Signature", dustSig)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, reqDust)
	if rec.Code != http.StatusOK {
		t.Fatalf("Dust valid webhook expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	// Duplicate event returns 200 duplicate=true
	reqDustDup := httptest.NewRequest(http.MethodPost, "/webhooks/dust", strings.NewReader(string(dustBody)))
	reqDustDup.Header.Set("X-Dust-Event-Id", "evt-1")
	reqDustDup.Header.Set("X-Dust-Timestamp", strconv.FormatInt(now.UnixMilli(), 10))
	reqDustDup.Header.Set("X-Dust-Signature", dustSig)
	recDup := httptest.NewRecorder()
	r.ServeHTTP(recDup, reqDustDup)
	if recDup.Code != http.StatusOK || !strings.Contains(recDup.Body.String(), `"duplicate":true`) {
		t.Fatalf("Dust duplicate webhook expected duplicate=true, got %d: %s", recDup.Code, recDup.Body.String())
	}
	// Tampered Dust body rejected with 401
	reqDustBad := httptest.NewRequest(http.MethodPost, "/webhooks/dust", strings.NewReader(string(dustBody)+" "))
	reqDustBad.Header.Set("X-Dust-Event-Id", "evt-2")
	reqDustBad.Header.Set("X-Dust-Timestamp", strconv.FormatInt(now.UnixMilli(), 10))
	reqDustBad.Header.Set("X-Dust-Signature", dustSig)
	recBad := httptest.NewRecorder()
	r.ServeHTTP(recBad, reqDustBad)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("Dust tampered body expected 401, got %d", recBad.Code)
	}

	// 2. Clerk Svix webhook
	clerkBody := []byte(`{"type":"organization.created","data":{"id":"org_123"}}`)
	svixID := "msg_1"
	svixTS := strconv.FormatInt(now.Unix(), 10)
	svixMac := hmac.New(sha256.New, []byte("0123456789abcdef0123456789abcdef"))
	svixMac.Write([]byte(svixID + "." + svixTS + "." + string(clerkBody)))
	svixSig := "v1," + base64.StdEncoding.EncodeToString(svixMac.Sum(nil))
	reqClerk := httptest.NewRequest(http.MethodPost, "/webhooks/clerk", strings.NewReader(string(clerkBody)))
	reqClerk.Header.Set("svix-id", svixID)
	reqClerk.Header.Set("svix-timestamp", svixTS)
	reqClerk.Header.Set("svix-signature", svixSig)
	recClerk := httptest.NewRecorder()
	r.ServeHTTP(recClerk, reqClerk)
	if recClerk.Code != http.StatusOK {
		t.Fatalf("Clerk Svix valid expected 200, got %d: %s", recClerk.Code, recClerk.Body.String())
	}

	// 3. Slack Events (raw-byte HMAC over non-canonical JSON whitespace) & Slack Commands (form-urlencoded)
	slackBody := []byte(`{ "type": "url_verification", "challenge": "abc-xyz" }`)
	slackTS := strconv.FormatInt(now.Unix(), 10)
	slackSig := "v0=" + hmacSHA256Hex(cfg.SlackSigningSecret, []byte("v0:"+slackTS+":"+string(slackBody)))
	reqSlack := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/slack/events", strings.NewReader(string(slackBody)))
	reqSlack.Header.Set("X-Slack-Request-Timestamp", slackTS)
	reqSlack.Header.Set("X-Slack-Signature", slackSig)
	recSlack := httptest.NewRecorder()
	r.ServeHTTP(recSlack, reqSlack)
	if recSlack.Code != http.StatusOK || !strings.Contains(recSlack.Body.String(), "abc-xyz") {
		t.Fatalf("Slack events challenge expected 200 with challenge, got %d: %s", recSlack.Code, recSlack.Body.String())
	}
	// Slack command form-urlencoded
	slackCmdBody := []byte("command=%2Fpolo&text=search+airbus&user_id=U123")
	slackCmdSig := "v0=" + hmacSHA256Hex(cfg.SlackSigningSecret, []byte("v0:"+slackTS+":"+string(slackCmdBody)))
	reqSlackCmd := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/slack/commands", strings.NewReader(string(slackCmdBody)))
	reqSlackCmd.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqSlackCmd.Header.Set("X-Slack-Request-Timestamp", slackTS)
	reqSlackCmd.Header.Set("X-Slack-Signature", slackCmdSig)
	recSlackCmd := httptest.NewRecorder()
	r.ServeHTTP(recSlackCmd, reqSlackCmd)
	if recSlackCmd.Code != http.StatusOK {
		t.Fatalf("Slack slash command expected 200, got %d: %s", recSlackCmd.Code, recSlackCmd.Body.String())
	}

	// 4. Twilio: UNCONDITIONAL X-Twilio-Signature enforcement on TwiML + real <Response><Dial> XML + TCPA STOP!
	twimlPath := "/api/v1/integrations/twilio-voice/twiml/call-42"
	twimlForm := url.Values{"CallSid": {"CA123"}, "From": {"+33123456789"}}
	// 4a. Missing X-Twilio-Signature MUST return 401 (fixing legacy missing-header bypass!)
	reqTwNoSig := httptest.NewRequest(http.MethodPost, twimlPath, strings.NewReader(twimlForm.Encode()))
	reqTwNoSig.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recTwNoSig := httptest.NewRecorder()
	r.ServeHTTP(recTwNoSig, reqTwNoSig)
	if recTwNoSig.Code != http.StatusUnauthorized {
		t.Fatalf("SEC-04 violation: TwiML without X-Twilio-Signature MUST return 401, got %d", recTwNoSig.Code)
	}
	// 4b. Valid X-Twilio-Signature returns real <Response><Dial record="record-from-answer-dual"><Number>+33612345678</Number></Dial></Response>
	twSig := ComputeTwilioSignature(cfg.PublicBaseURL+twimlPath, twimlForm, cfg.TwilioAuthToken)
	reqTwOK := httptest.NewRequest(http.MethodPost, twimlPath, strings.NewReader(twimlForm.Encode()))
	reqTwOK.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqTwOK.Header.Set("X-Twilio-Signature", twSig)
	recTwOK := httptest.NewRecorder()
	r.ServeHTTP(recTwOK, reqTwOK)
	if recTwOK.Code != http.StatusOK || !strings.Contains(recTwOK.Body.String(), `<Dial record="record-from-answer-dual"><Number>+33612345678</Number></Dial>`) {
		t.Fatalf("TwiML expected real <Dial> XML, got %d: %s", recTwOK.Code, recTwOK.Body.String())
	}
	// 4c. Twilio inbound SMS STOP keyword
	smsPath := "/api/v1/integrations/twilio/webhook/inbound"
	smsForm := url.Values{"From": {"+33600000001"}, "To": {"+33699999999"}, "Body": {"STOP"}, "MessageSid": {"SM1"}}
	smsSig := ComputeTwilioSignature(cfg.PublicBaseURL+smsPath, smsForm, cfg.TwilioAuthToken)
	reqSMS := httptest.NewRequest(http.MethodPost, smsPath, strings.NewReader(smsForm.Encode()))
	reqSMS.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqSMS.Header.Set("X-Twilio-Signature", smsSig)
	recSMS := httptest.NewRecorder()
	r.ServeHTTP(recSMS, reqSMS)
	if recSMS.Code != http.StatusOK || !strings.Contains(recSMS.Body.String(), "unsubscribed") {
		t.Fatalf("Twilio STOP expected unsubscribe TwiML, got %d: %s", recSMS.Code, recSMS.Body.String())
	}

	// 5. Zoom raw-body HMAC + url_validation challenge
	zoomBody := []byte(`{ "event":"endpoint.url_validation", "payload": { "plainToken": "zoom-token-123" } }`)
	zoomTS := strconv.FormatInt(now.Unix(), 10)
	zoomSig := "v0=" + hmacSHA256Hex(cfg.ZoomWebhookSecret, []byte("v0:"+zoomTS+":"+string(zoomBody)))
	reqZoom := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/zoom/webhook", strings.NewReader(string(zoomBody)))
	reqZoom.Header.Set("x-zm-request-timestamp", zoomTS)
	reqZoom.Header.Set("x-zm-signature", zoomSig)
	recZoom := httptest.NewRecorder()
	r.ServeHTTP(recZoom, reqZoom)
	if recZoom.Code != http.StatusOK || !strings.Contains(recZoom.Body.String(), hmacSHA256Hex(cfg.ZoomWebhookSecret, []byte("zoom-token-123"))) {
		t.Fatalf("Zoom url_validation failed: %d %s", recZoom.Code, recZoom.Body.String())
	}

	// 6. Microsoft Teams & Graph webhook: handles BOTH GET and POST ?validationToken=... AND validates clientState!
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		reqG := httptest.NewRequest(method, "/api/v1/integrations/teams/webhook?validationToken=ms-token-99", nil)
		recG := httptest.NewRecorder()
		r.ServeHTTP(recG, reqG)
		if recG.Code != http.StatusOK || recG.Body.String() != "ms-token-99" {
			t.Fatalf("MS Graph %s validationToken failed: %d %q", method, recG.Code, recG.Body.String())
		}
	}
	// Invalid clientState rejected with 401
	reqBadState := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/microsoft/webhook/notifications", strings.NewReader(`{"value":[{"clientState":"wrong"}]}`))
	recBadState := httptest.NewRecorder()
	r.ServeHTTP(recBadState, reqBadState)
	if recBadState.Code != http.StatusUnauthorized {
		t.Fatalf("MS Graph bad clientState expected 401, got %d", recBadState.Code)
	}

	// 7. DocuSign raw-byte HMAC
	dsBody := []byte(`{"event":"envelope-completed","envelopeId":"env-1"}`)
	dsMac := hmac.New(sha256.New, []byte(cfg.DocuSignWebhookSecret))
	dsMac.Write(dsBody)
	dsSig := base64.StdEncoding.EncodeToString(dsMac.Sum(nil))
	reqDS := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/docusign/webhook", strings.NewReader(string(dsBody)))
	reqDS.Header.Set("X-DocuSign-Signature-1", dsSig)
	recDS := httptest.NewRecorder()
	r.ServeHTTP(recDS, reqDS)
	if recDS.Code != http.StatusOK {
		t.Fatalf("DocuSign valid expected 200, got %d", recDS.Code)
	}
	reqDSBad := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/docusign/webhook", strings.NewReader(string(dsBody)+"tamper"))
	reqDSBad.Header.Set("X-DocuSign-Signature-1", dsSig)
	recDSBad := httptest.NewRecorder()
	r.ServeHTTP(recDSBad, reqDSBad)
	if recDSBad.Code != http.StatusUnauthorized {
		t.Fatalf("DocuSign tampered expected 401, got %d", recDSBad.Code)
	}

	// 8. Zoom +/-5m replay window MUST reject stale timestamps even with valid HMAC!
	staleZoomTS := strconv.FormatInt(now.Add(-10*time.Minute).Unix(), 10)
	staleZoomSig := "v0=" + hmacSHA256Hex(cfg.ZoomWebhookSecret, []byte("v0:"+staleZoomTS+":"+string(zoomBody)))
	reqZoomStale := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/zoom/webhook", strings.NewReader(string(zoomBody)))
	reqZoomStale.Header.Set("x-zm-request-timestamp", staleZoomTS)
	reqZoomStale.Header.Set("x-zm-signature", staleZoomSig)
	recZoomStale := httptest.NewRecorder()
	r.ServeHTTP(recZoomStale, reqZoomStale)
	if recZoomStale.Code != http.StatusUnauthorized {
		t.Fatalf("SEC-04 violation: stale Zoom webhook (>5m) MUST return 401, got %d", recZoomStale.Code)
	}

	// 9. HubSpot v3 signature (valid, tampered, and expired replay window!)
	cfg.HubSpotClientSecret = "hubspot_client_secret_test_1234567890"
	r.Post("/api/v1/integrations/hubspot/webhook", h.HandleHubSpotWebhook)
	hsPath := "/api/v1/integrations/hubspot/webhook"
	hsBody := []byte(`[{"eventId":1,"subscriptionType":"deal.creation","portalId":777}]`)
	hsTS := strconv.FormatInt(now.UnixMilli(), 10)
	hsSig := ComputeHubSpotV3Signature(http.MethodPost, cfg.PublicBaseURL+hsPath, hsBody, hsTS, cfg.HubSpotClientSecret)

	reqHSOK := httptest.NewRequest(http.MethodPost, hsPath, strings.NewReader(string(hsBody)))
	reqHSOK.Header.Set("X-HubSpot-Request-Timestamp", hsTS)
	reqHSOK.Header.Set("X-HubSpot-Signature-v3", hsSig)
	recHSOK := httptest.NewRecorder()
	r.ServeHTTP(recHSOK, reqHSOK)
	if recHSOK.Code != http.StatusOK {
		t.Fatalf("HubSpot v3 valid webhook expected 200, got %d: %s", recHSOK.Code, recHSOK.Body.String())
	}

	// Invalid HubSpot v3 signature -> 401
	reqHSBad := httptest.NewRequest(http.MethodPost, hsPath, strings.NewReader(string(hsBody)))
	reqHSBad.Header.Set("X-HubSpot-Request-Timestamp", hsTS)
	reqHSBad.Header.Set("X-HubSpot-Signature-v3", "invalid-sig-base64==")
	recHSBad := httptest.NewRecorder()
	r.ServeHTTP(recHSBad, reqHSBad)
	if recHSBad.Code != http.StatusUnauthorized {
		t.Fatalf("HubSpot v3 invalid signature expected 401, got %d", recHSBad.Code)
	}

	// Stale HubSpot v3 timestamp (>5m replay window) -> 401
	hsStaleTS := strconv.FormatInt(now.Add(-6*time.Minute).UnixMilli(), 10)
	hsStaleSig := ComputeHubSpotV3Signature(http.MethodPost, cfg.PublicBaseURL+hsPath, hsBody, hsStaleTS, cfg.HubSpotClientSecret)
	reqHSStale := httptest.NewRequest(http.MethodPost, hsPath, strings.NewReader(string(hsBody)))
	reqHSStale.Header.Set("X-HubSpot-Request-Timestamp", hsStaleTS)
	reqHSStale.Header.Set("X-HubSpot-Signature-v3", hsStaleSig)
	recHSStale := httptest.NewRecorder()
	r.ServeHTTP(recHSStale, reqHSStale)
	if recHSStale.Code != http.StatusUnauthorized {
		t.Fatalf("HubSpot v3 stale timestamp expected 401, got %d", recHSStale.Code)
	}
}

func TestOutboundDispatcher_SSRFBlocking_Signing_Retries_And_AutoDisable(t *testing.T) {
	// 1. SSRF IP & URL blocking checks
	blockedIPs := []string{
		"127.0.0.1", "127.0.1.5",
		"169.254.169.254", // AWS/Azure/GCP metadata
		"10.0.0.1", "172.16.5.4", "192.168.1.10",
		"100.64.0.1", "0.0.0.0",
		"::1", "fc00::1", "fe80::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:10.0.0.1",
	}
	for _, raw := range blockedIPs {
		ip := net.ParseIP(raw)
		if !IsBlockedIP(ip) {
			t.Fatalf("SSRF gap: expected IP %s to be blocked", raw)
		}
	}
	if IsBlockedIP(net.ParseIP("93.184.216.34")) {
		t.Fatalf("public IP 93.184.216.34 must NOT be blocked")
	}

	strictDispatcher := NewDispatcher(DispatcherOptions{MaxRetries: 2, BaseBackoff: time.Millisecond})
	for _, badURL := range []string{
		"https://127.0.0.1/hook",
		"https://169.254.169.254/latest/meta-data/",
		"https://10.0.0.1/internal",
		"https://localhost/hook",
		"http://hooks.example.com/non-https",
	} {
		sub := &Subscription{ID: "sub-ssrf-" + badURL, TargetURL: badURL, SigningSecret: "whsec_test", Active: true}
		res := strictDispatcher.Dispatch(context.Background(), sub, "deal.won", []byte(`{"id":"1"}`))
		if res.Delivered || res.Error == nil {
			t.Fatalf("expected SSRF/URL rejection for %s, got %+v", badURL, res)
		}
	}

	// 2. Signed delivery + exponential retry (succeeds on 3rd attempt)
	var attempts atomic.Int32
	var receivedSig string
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		receivedSig = r.Header.Get("X-Polo-Signature")
		if n < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer receiver.Close()

	testDispatcher := NewDispatcher(DispatcherOptions{
		MaxRetries:         5,
		BaseBackoff:        2 * time.Millisecond,
		AutoDisableAt:      10,
		AllowPrivateInTest: true,
	})
	sub := &Subscription{ID: "sub-ok", TargetURL: receiver.URL, SigningSecret: "whsec_super_secret", Active: true}
	res := testDispatcher.Dispatch(context.Background(), sub, "opportunity.stage_changed", []byte(`{"stage":"closed_won"}`))
	if !res.Delivered || res.Attempts != 3 || !strings.HasPrefix(receivedSig, "t=") || !strings.Contains(receivedSig, ",v1=") {
		t.Fatalf("expected delivery on attempt 3 with X-Polo-Signature, got res=%+v sig=%q", res, receivedSig)
	}

	// 3. Auto-disable after 10 consecutive failures!
	alwaysFail := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer alwaysFail.Close()

	failDispatcher := NewDispatcher(DispatcherOptions{
		MaxRetries:         1,
		BaseBackoff:        time.Millisecond,
		AutoDisableAt:      10,
		AllowPrivateInTest: true,
	})
	failSub := &Subscription{ID: "sub-flaky", TargetURL: alwaysFail.URL, SigningSecret: "whsec_fail", Active: true}
	for i := 1; i <= 10; i++ {
		r := failDispatcher.Dispatch(context.Background(), failSub, "lead.created", []byte(fmt.Sprintf(`{"n":%d}`, i)))
		if r.Delivered {
			t.Fatalf("expected failure on dispatch %d", i)
		}
		if i < 10 && !r.SubscriptionActive {
			t.Fatalf("subscription disabled too early at failure %d", i)
		}
		if i == 10 && r.SubscriptionActive {
			t.Fatalf("subscription MUST be auto-disabled after 10 consecutive failures")
		}
	}
	// 11th call immediately rejected as disabled without hitting network
	r11 := failDispatcher.Dispatch(context.Background(), failSub, "lead.created", []byte(`{"n":11}`))
	if r11.Error != ErrSubscriptionOff {
		t.Fatalf("expected ErrSubscriptionOff after auto-disable, got %v", r11.Error)
	}
}

func TestOdooDustOrgLookup_And_WebhookPersistenceToSyncEvent(t *testing.T) {
	now := time.Date(2026, 12, 4, 20, 0, 0, 0, time.UTC)
	keyMaterial := "token_key_material_0123456789abcdef0123456789abcdef"
	dustSecret := "whsec_dust_secret_tenant7_1234567890"
	expectedDustHash := HashWebhookSigningSecret(dustSecret, []byte(keyMaterial))
	svixKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))

	type createdEvent struct {
		CompanyID int
		Source    string
		EventType string
	}
	var mu sync.Mutex
	var persisted []createdEvent

	mockOdoo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int64          `json:"id"`
			Params map[string]any `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		svc, _ := req.Params["service"].(string)
		method, _ := req.Params["method"].(string)
		if svc == "common" && method == "authenticate" {
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": 2})
			return
		}
		args, _ := req.Params["args"].([]any)
		model, _ := args[3].(string)
		ormMethod, _ := args[4].(string)
		ormArgs, _ := args[5].([]any)
		kwargs, _ := args[6].(map[string]any)
		companyID := 1
		if ctxMap, ok := kwargs["context"].(map[string]any); ok {
			if cids, ok := ctxMap["allowed_company_ids"].([]any); ok && len(cids) > 0 {
				companyID = int(cids[0].(float64))
			}
		}

		switch ormMethod {
		case "search_read":
			switch model {
			case "polo.integration.config":
				domRaw, _ := json.Marshal(ormArgs)
				domStr := string(domRaw)
				switch {
				case strings.Contains(domStr, `"dust"`):
					_ = json.NewEncoder(w).Encode(map[string]any{
						"jsonrpc": "2.0", "id": req.ID,
						"result": []map[string]any{{"id": 1, "company_id": []any{7, "Tenant 7"}, "config_json": fmt.Sprintf(`{"dust_webhook_secret_hash":%q,"company_uuid":"org-tenant-7"}`, expectedDustHash)}},
					})
					return
				case strings.Contains(domStr, `"hubspot"`):
					_ = json.NewEncoder(w).Encode(map[string]any{
						"jsonrpc": "2.0", "id": req.ID,
						"result": []map[string]any{{"id": 2, "company_id": []any{4, "Tenant 4"}, "config_json": `{"portal_id":"888"}`}},
					})
					return
				case strings.Contains(domStr, `"slack"`):
					_ = json.NewEncoder(w).Encode(map[string]any{
						"jsonrpc": "2.0", "id": req.ID,
						"result": []map[string]any{{"id": 3, "company_id": []any{5, "Tenant 5"}, "config_json": `{"team_id":"T999"}`}},
					})
					return
				default:
					_ = json.NewEncoder(w).Encode(map[string]any{
						"jsonrpc": "2.0", "id": req.ID,
						"result": []map[string]any{{"id": 4, "company_id": []any{3, "Tenant 3"}, "config_json": `{}`}},
					})
					return
				}
			case "res.company":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": []map[string]any{{"id": 6, "legacy_uuid": "org-tenant-6"}},
				})
				return
			case "polo.graph.subscription":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": []map[string]any{{"id": 9, "company_id": []any{8, "Tenant 8"}}},
				})
				return
			case "polo.signature.request":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": []map[string]any{{"id": 10, "company_id": []any{9, "Tenant 9"}}},
				})
				return
			default:
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": []map[string]any{}})
				return
			}
		case "create":
			if model == "polo.sync.event" && len(ormArgs) > 0 {
				if vals, ok := ormArgs[0].(map[string]any); ok {
					src, _ := vals["source"].(string)
					et, _ := vals["event_type"].(string)
					mu.Lock()
					persisted = append(persisted, createdEvent{CompanyID: companyID, Source: src, EventType: et})
					mu.Unlock()
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": 100})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": true})
	}))
	defer mockOdoo.Close()

	cfg := &config.Config{
		Environment:           "test",
		PublicBaseURL:         "https://api.polo.test",
		IntegrationTokenKey:   keyMaterial,
		DustWebhookSecret:     dustSecret,
		ClerkWebhookSecret:    "whsec_" + svixKey,
		SlackSigningSecret:    "slack_secret_persist_123456",
		TwilioAuthToken:       "twilio_token_persist_123456",
		ZoomWebhookSecret:     "zoom_secret_persist_123456",
		DocuSignWebhookSecret: "docusign_secret_persist_123456",
		GraphClientState:      "graph_state_persist_123456",
		HubSpotClientSecret:   "hubspot_secret_persist_123456",
	}
	oc := odoo.NewHTTPClient(odoo.ClientConfig{BaseURL: mockOdoo.URL, DB: "polo", Login: "svc", APIKey: "k"})
	h := NewIngressHandler(cfg, oc, nil, metrics.NewRegistry())
	h.DustLookup = &OdooDustOrgLookup{Odoo: oc}
	h.NowFn = func() time.Time { return now }

	// 1. Dust org lookup resolves Tenant 7 (org-tenant-7) and persists polo.sync.event under CompanyID=7!
	dustBody := []byte(`{"orgId":"org-tenant-7","event":"doc.sync"}`)
	reqDust := httptest.NewRequest(http.MethodPost, "/webhooks/dust", strings.NewReader(string(dustBody)))
	reqDust.Header.Set("X-Dust-Event-Id", "evt-dust-7")
	reqDust.Header.Set("X-Dust-Event", "doc.sync")
	reqDust.Header.Set("X-Dust-Timestamp", strconv.FormatInt(now.UnixMilli(), 10))
	reqDust.Header.Set("X-Dust-Signature", "sha256="+hmacSHA256Hex(dustSecret, dustBody))
	rec := httptest.NewRecorder()
	h.HandleDustWebhook(rec, reqDust)
	if rec.Code != http.StatusOK {
		t.Fatalf("Dust lookup expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. HubSpot persists under CompanyID=4 (matched portalId=888)
	hsPath := "/api/v1/integrations/hubspot/webhook"
	hsBody := []byte(`[{"subscriptionType":"contact.creation","portalId":888}]`)
	hsTS := strconv.FormatInt(now.UnixMilli(), 10)
	reqHS := httptest.NewRequest(http.MethodPost, hsPath, strings.NewReader(string(hsBody)))
	reqHS.Header.Set("X-HubSpot-Request-Timestamp", hsTS)
	reqHS.Header.Set("X-HubSpot-Signature-v3", ComputeHubSpotV3Signature(http.MethodPost, cfg.PublicBaseURL+hsPath, hsBody, hsTS, cfg.HubSpotClientSecret))
	recHS := httptest.NewRecorder()
	h.HandleHubSpotWebhook(recHS, reqHS)
	if recHS.Code != http.StatusOK {
		t.Fatalf("HubSpot persist expected 200, got %d", recHS.Code)
	}

	// 3. Slack event persists under CompanyID=5 (matched team_id=T999)
	slBody := []byte(`{"type":"event_callback","team_id":"T999","event":{"type":"app_mention"}}`)
	slTS := strconv.FormatInt(now.Unix(), 10)
	reqSL := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/slack/events", strings.NewReader(string(slBody)))
	reqSL.Header.Set("X-Slack-Request-Timestamp", slTS)
	reqSL.Header.Set("X-Slack-Signature", "v0="+hmacSHA256Hex(cfg.SlackSigningSecret, []byte("v0:"+slTS+":"+string(slBody))))
	recSL := httptest.NewRecorder()
	h.HandleSlackEvents(recSL, reqSL)
	if recSL.Code != http.StatusOK {
		t.Fatalf("Slack event persist expected 200, got %d", recSL.Code)
	}

	// 4. Graph notification persists under CompanyID=8 (matched subscriptionId)
	grBody := []byte(`{"value":[{"subscriptionId":"sub-8","clientState":"graph_state_persist_123456","changeType":"updated"}]}`)
	reqGR := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/microsoft/webhook/notifications", strings.NewReader(string(grBody)))
	recGR := httptest.NewRecorder()
	h.HandleMicrosoftGraphWebhook(recGR, reqGR)
	if recGR.Code != http.StatusAccepted {
		t.Fatalf("Graph persist expected 202, got %d", recGR.Code)
	}

	// 5. DocuSign persists under CompanyID=9 (matched envelopeId)
	dsBody := []byte(`{"event":"envelope-completed","envelopeId":"env-9"}`)
	dsMac := hmac.New(sha256.New, []byte(cfg.DocuSignWebhookSecret))
	dsMac.Write(dsBody)
	reqDS := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/docusign/webhook", strings.NewReader(string(dsBody)))
	reqDS.Header.Set("X-DocuSign-Signature-1", base64.StdEncoding.EncodeToString(dsMac.Sum(nil)))
	recDS := httptest.NewRecorder()
	h.HandleDocuSignWebhook(recDS, reqDS)
	if recDS.Code != http.StatusOK {
		t.Fatalf("DocuSign persist expected 200, got %d", recDS.Code)
	}

	// 6. Clerk persists under CompanyID=6 (matched clerk_org_id)
	ckBody := []byte(`{"type":"organization.updated","data":{"id":"org_6"}}`)
	svixID := "msg_persist_6"
	svixTS := strconv.FormatInt(now.Unix(), 10)
	svixMac := hmac.New(sha256.New, []byte("0123456789abcdef0123456789abcdef"))
	svixMac.Write([]byte(svixID + "." + svixTS + "." + string(ckBody)))
	reqCK := httptest.NewRequest(http.MethodPost, "/webhooks/clerk", strings.NewReader(string(ckBody)))
	reqCK.Header.Set("svix-id", svixID)
	reqCK.Header.Set("svix-timestamp", svixTS)
	reqCK.Header.Set("svix-signature", "v1,"+base64.StdEncoding.EncodeToString(svixMac.Sum(nil)))
	recCK := httptest.NewRecorder()
	h.HandleClerkWebhook(recCK, reqCK)
	if recCK.Code != http.StatusOK {
		t.Fatalf("Clerk persist expected 200, got %d", recCK.Code)
	}

	mu.Lock()
	defer mu.Unlock()
	expectedBySource := map[string]int{
		"dust.webhook":     7,
		"hubspot.webhook":  4,
		"slack.events":     5,
		"microsoft.graph":  8,
		"docusign.webhook": 9,
		"clerk.webhook":    6,
	}
	found := make(map[string]int)
	for _, ev := range persisted {
		found[ev.Source] = ev.CompanyID
	}
	for src, wantCID := range expectedBySource {
		if gotCID, ok := found[src]; !ok || gotCID != wantCID {
			t.Fatalf("expected persisted polo.sync.event for %s with companyID=%d, got found=%+v", src, wantCID, persisted)
		}
	}
}
