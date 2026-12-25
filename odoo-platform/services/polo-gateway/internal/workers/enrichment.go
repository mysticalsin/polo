package workers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/config"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/odoo"
	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/webhooks"
)

var (
	htmlTitleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	htmlMetaDescRe = regexp.MustCompile(`(?is)<meta[^>]+name=["']description["'][^>]+content=["']([^"']+)["']`)
	validHostRe = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
)

var ccTLDCountryMap = map[string]string{
	"fr": "FR", "de": "DE", "es": "ES", "it": "IT", "nl": "NL", "be": "BE",
	"ch": "CH", "lu": "LU", "uk": "GB", "gb": "GB", "ie": "IE", "at": "AT",
	"se": "SE", "no": "NO", "dk": "DK", "fi": "FI", "pt": "PT", "pl": "PL",
	"cz": "CZ", "eu": "EU", "us": "US", "ca": "CA", "jp": "JP", "sg": "SG",
	"ae": "AE", "sa": "SA", "au": "AU",
}

// EnrichmentJob represents a single queued account enrichment task claimed from Odoo S2S.
type EnrichmentJob struct {
	ID          int    `json:"id"`
	CompanyID   int    `json:"company_id"`
	PartnerID   int    `json:"partner_id"`
	CompanyName string `json:"company_name"`
	Domain      string `json:"domain"`
	Website     string `json:"website"`
	CountryCode string `json:"country_code"`
	Industry    string `json:"industry"`
	TargetURL   string `json:"target_url,omitempty"`
}

// EnrichmentResult holds deterministic domain/company enrichment output written back to Odoo S2S.
type EnrichmentResult struct {
	JobID               int            `json:"job_id"`
	CompanyID           int            `json:"company_id"`
	PartnerID           int            `json:"partner_id"`
	Status              string         `json:"status"`
	Provider            string         `json:"provider"`
	Mode                string         `json:"mode"`
	SourceTrust         string         `json:"source_trust"`
	ConfidenceBps       int            `json:"confidence_bps"`
	NormalizedDomain    string         `json:"normalized_domain"`
	CanonicalWebsite    string         `json:"canonical_website,omitempty"`
	InferredCountryCode string         `json:"inferred_country_code,omitempty"`
	InferredSector      string         `json:"inferred_sector"`
	DomainType          string         `json:"domain_type"`
	EmailPattern        string         `json:"email_pattern,omitempty"`
	PageTitle           string         `json:"page_title,omitempty"`
	PageDescription     string         `json:"page_description,omitempty"`
	EgressBlocked       bool           `json:"egress_blocked"`
	EgressReason        string         `json:"egress_reason,omitempty"`
	CompletedAt         string         `json:"completed_at"`
	Payload             map[string]any `json:"payload"`
}

// EnrichmentWorker polls Odoo S2S `/polo/internal/v1/enrichment/claim-next`, runs deterministic
// egress-governed domain/company enrichment, and reports results to `/polo/internal/v1/enrichment/{id}/complete`.
type EnrichmentWorker struct {
	Odoo              odoo.Client
	Config            *config.Config
	HTTPClient        *http.Client
	PollInterval      time.Duration
	Logger            *slog.Logger
	WorkerID          string
	EnableRemoteProbe bool
	AllowHTTPInTest   bool
	CompanyIDs        []int // optional explicit company list; auto-discovers res.company (fallback [1]) when empty
}

// NewEnrichmentWorker constructs a production EnrichmentWorker honoring deployment-mode air-gap rules
// and connect-time SSRF IP pinning (prevents DNS-rebinding TOCTOU even if EnableRemoteProbe is enabled).
func NewEnrichmentWorker(oc odoo.Client, cfg *config.Config, logger *slog.Logger) *EnrichmentWorker {
	if logger == nil {
		logger = slog.Default()
	}
	poll := 15 * time.Second
	if cfg != nil && cfg.EnrichmentPollInterval > 0 {
		poll = cfg.EnrichmentPollInterval
	}
	dialer := &net.Dialer{
		Timeout:   4 * time.Second,
		KeepAlive: 15 * time.Second,
		Control: func(_ string, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				host = address
			}
			ip := net.ParseIP(strings.Trim(host, "[]"))
			if webhooks.IsMetadataIP(ip) || webhooks.IsBlockedIP(ip) {
				return webhooks.ErrSSRFBlocked
			}
			return nil
		},
	}
	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   4 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	return &EnrichmentWorker{
		Odoo:         oc,
		Config:       cfg,
		PollInterval: poll,
		Logger:       logger,
		WorkerID:     "polo-gw-enrich-" + uuid.NewString()[:8],
		HTTPClient: &http.Client{
			Timeout:   5 * time.Second,
			Transport: transport,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		EnableRemoteProbe: false,
	}
}

// Start launches the cancellable background polling loop and returns a stop func that waits for clean exit.
func (w *EnrichmentWorker) Start(parentCtx context.Context) func() {
	ctx, cancel := context.WithCancel(parentCtx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		w.Run(ctx)
	}()
	return func() {
		cancel()
		wg.Wait()
	}
}

// Run polls for enrichment jobs until ctx is cancelled.
func (w *EnrichmentWorker) Run(ctx context.Context) {
	if w.Odoo == nil {
		return
	}
	interval := w.PollInterval
	if interval <= 0 {
		interval = 15 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// Drain up to 5 queued jobs per tick while context stays alive
			for i := 0; i < 5; i++ {
				if ctx.Err() != nil {
					return
				}
				processed, err := w.PollOnce(ctx)
				if err != nil {
					if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
						w.Logger.Debug("enrichment poll cycle skipped", "error", err)
					}
					break
				}
				if !processed {
					break
				}
			}
		}
	}
}

func (w *EnrichmentWorker) targetCompanyIDs(ctx context.Context) []int {
	if len(w.CompanyIDs) > 0 {
		return w.CompanyIDs
	}
	if w.Odoo != nil {
		if rows, err := w.Odoo.SearchRead(ctx, 0, "res.company", nil, odoo.SearchOptions{
			Fields: []string{"id"},
			Limit:  100,
		}); err == nil && len(rows) > 0 {
			ids := make([]int, 0, len(rows))
			for _, row := range rows {
				if cid := asIntVal(row["id"]); cid > 0 {
					ids = append(ids, cid)
				}
			}
			if len(ids) > 0 {
				return ids
			}
		}
	}
	return []int{1}
}

// PollOnce claims at most one pending job across active companies from Odoo S2S, enriches it, and writes completion back to Odoo.
func (w *EnrichmentWorker) PollOnce(ctx context.Context) (bool, error) {
	if w.Odoo == nil {
		return false, nil
	}
	deployMode := "saas_pooled"
	if w.Config != nil && w.Config.DeploymentMode != "" {
		deployMode = w.Config.DeploymentMode
	}

	for _, cid := range w.targetCompanyIDs(ctx) {
		var rawResp map[string]any
		status, err := w.Odoo.CallS2S(ctx, http.MethodPost, "/polo/internal/v1/enrichment/claim-next", cid, map[string]any{
			"company_id":      cid,
			"worker_id":       w.WorkerID,
			"deployment_mode": deployMode,
		}, &rawResp)
		if err != nil {
			// 204 / 404 means no pending job (or endpoint not enabled on minimal Odoo) — check next tenant
			if status == http.StatusNotFound || status == http.StatusNoContent || errors.Is(err, odoo.ErrNotFound) {
				continue
			}
			return false, err
		}
		if status == http.StatusNoContent || rawResp == nil {
			continue
		}
		job, ok := parseClaimedJob(rawResp)
		if !ok {
			continue
		}
		if job.CompanyID <= 0 {
			job.CompanyID = cid
		}
		_, err = w.ProcessJob(ctx, job)
		return true, err
	}
	return false, nil
}

// ProcessJob performs deterministic egress-governed enrichment for job and submits completion to Odoo S2S.
func (w *EnrichmentWorker) ProcessJob(ctx context.Context, job EnrichmentJob) (*EnrichmentResult, error) {
	res := w.Enrich(ctx, job)
	if w.Odoo != nil && job.ID > 0 {
		path := fmt.Sprintf("/polo/internal/v1/enrichment/%d/complete", job.ID)
		completePayload := map[string]any{
			"company_id":     job.CompanyID,
			"partner_id":     job.PartnerID,
			"status":         res.Status,
			"provider":       res.Provider,
			"mode":           res.Mode,
			"source_trust":   res.SourceTrust,
			"confidence_bps": res.ConfidenceBps,
			"egress_blocked": res.EgressBlocked,
			"egress_reason":  res.EgressReason,
			"completed_at":   res.CompletedAt,
			"payload":        res.Payload,
		}
		if _, err := w.Odoo.CallS2S(ctx, http.MethodPost, path, job.CompanyID, completePayload, nil); err != nil {
			return res, err
		}
	}
	return res, nil
}

// Enrich executes deterministic structural domain/company enrichment while strictly enforcing
// webhooks.ValidateOutboundURL and ZERO public network egress in onprem_airgapped mode.
func (w *EnrichmentWorker) Enrich(ctx context.Context, job EnrichmentJob) *EnrichmentResult {
	deployMode := "saas_pooled"
	var allowedCIDRs, allowedHosts []string
	allowNonEu := false
	isAirgapped := false
	if w.Config != nil {
		deployMode = w.Config.DeploymentMode
		allowedCIDRs = w.Config.AirgapAllowedCIDRs
		allowedHosts = w.Config.AirgapAllowedHosts
		allowNonEu = w.Config.AllowNonEuLLM
		isAirgapped = w.Config.IsAirgapped()
	}

	domain := normalizeDomain(job.Domain)
	if domain == "" {
		domain = normalizeDomain(job.Website)
	}
	country := strings.ToUpper(strings.TrimSpace(job.CountryCode))
	if country == "" && domain != "" {
		country = inferCountryFromDomain(domain)
	}
	sector := strings.TrimSpace(job.Industry)
	if sector == "" {
		sector = inferSector(job.CompanyName, domain)
	}
	domainType := classifyDomainType(domain)

	res := &EnrichmentResult{
		JobID:               job.ID,
		CompanyID:           job.CompanyID,
		PartnerID:           job.PartnerID,
		Status:              "completed",
		Provider:            "polo_structural_enrichment",
		Mode:                "saas_structural",
		SourceTrust:         "internal",
		ConfidenceBps:       6500,
		NormalizedDomain:    domain,
		InferredCountryCode: country,
		InferredSector:      sector,
		DomainType:          domainType,
		CompletedAt:         time.Now().UTC().Format(time.RFC3339),
	}
	if domain != "" {
		res.CanonicalWebsite = "https://" + domain
		res.EmailPattern = "first.last@" + domain
		res.ConfidenceBps = 7600
	}

	// Determine target URL for egress policy check
	targetURL := strings.TrimSpace(job.TargetURL)
	if targetURL == "" && domain != "" {
		targetURL = "https://" + domain
	}

	if isAirgapped {
		// AIR-GAP INVARIANT: ZERO public network calls in onprem_airgapped mode!
		res.Mode = "offline_airgapped"
		res.Provider = "polo_offline_structural"
		res.SourceTrust = "internal"
		if targetURL != "" {
			if _, err := webhooks.ValidateOutboundURL(targetURL, deployMode, allowedCIDRs, allowedHosts, allowNonEu, false); err != nil {
				res.EgressBlocked = true
				res.EgressReason = err.Error()
			}
		} else {
			res.EgressBlocked = true
			res.EgressReason = "air-gapped mode enforces offline structural enrichment only"
		}
	} else if targetURL != "" {
		if _, err := webhooks.ValidateOutboundURL(targetURL, deployMode, allowedCIDRs, allowedHosts, allowNonEu, w.AllowHTTPInTest); err != nil {
			res.EgressBlocked = true
			res.EgressReason = err.Error()
			res.Mode = "offline_egress_blocked"
		} else if w.EnableRemoteProbe && w.HTTPClient != nil {
			if title, desc, ok := w.probeSafeMetadata(ctx, targetURL); ok {
				res.PageTitle = title
				res.PageDescription = desc
				res.SourceTrust = "external"
				res.Provider = "polo_https_metadata"
				res.Mode = "saas_verified"
				res.ConfidenceBps = 8500
			}
		}
	}

	res.Payload = map[string]any{
		"normalized_domain":     res.NormalizedDomain,
		"canonical_website":     res.CanonicalWebsite,
		"inferred_country_code": res.InferredCountryCode,
		"inferred_sector":       res.InferredSector,
		"domain_type":           res.DomainType,
		"email_pattern":         res.EmailPattern,
		"page_title":            res.PageTitle,
		"page_description":      res.PageDescription,
		"mode":                  res.Mode,
		"egress_blocked":        res.EgressBlocked,
		"egress_reason":         res.EgressReason,
	}
	return res
}

func (w *EnrichmentWorker) probeSafeMetadata(ctx context.Context, targetURL string) (title, desc string, ok bool) {
	reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", "", false
	}
	req.Header.Set("User-Agent", "PoloPreSales-Enrichment/1.0")
	resp, err := w.HTTPClient.Do(req)
	if err != nil {
		return "", "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", false
	}
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil || len(bodyBytes) == 0 {
		return "", "", false
	}
	bodyStr := string(bodyBytes)
	if m := htmlTitleRe.FindStringSubmatch(bodyStr); len(m) == 2 {
		title = strings.TrimSpace(html.UnescapeString(m[1]))
	}
	if m := htmlMetaDescRe.FindStringSubmatch(bodyStr); len(m) == 2 {
		desc = strings.TrimSpace(html.UnescapeString(m[1]))
	}
	return title, desc, title != "" || desc != ""
}

func parseClaimedJob(raw map[string]any) (EnrichmentJob, bool) {
	if inner, ok := raw["job"].(map[string]any); ok {
		raw = inner
	} else if raw["job"] == nil {
		if _, hasKey := raw["job"]; hasKey {
			return EnrichmentJob{}, false
		}
	}
	id := asIntVal(raw["id"])
	if id <= 0 {
		id = asIntVal(raw["job_id"])
	}
	if id <= 0 {
		return EnrichmentJob{}, false
	}
	companyID := asIntVal(raw["company_id"])
	if companyID <= 0 {
		companyID = 1
	}
	return EnrichmentJob{
		ID:          id,
		CompanyID:   companyID,
		PartnerID:   asIntVal(raw["partner_id"]),
		CompanyName: strFromMap(raw, "company_name", "name", "partner_name"),
		Domain:      strFromMap(raw, "domain"),
		Website:     strFromMap(raw, "website"),
		CountryCode: strFromMap(raw, "country_code"),
		Industry:    strFromMap(raw, "industry"),
		TargetURL:   strFromMap(raw, "target_url"),
	}, true
}

func normalizeDomain(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil {
		return ""
	}
	host := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(u.Hostname())), "www.")
	if !validHostRe.MatchString(host) {
		return ""
	}
	return host
}

func inferCountryFromDomain(domain string) string {
	parts := strings.Split(domain, ".")
	if len(parts) < 2 {
		return ""
	}
	tld := parts[len(parts)-1]
	if cc, ok := ccTLDCountryMap[tld]; ok {
		return cc
	}
	return ""
}

func classifyDomainType(domain string) string {
	if domain == "" {
		return "unknown"
	}
	if strings.HasSuffix(domain, ".gov") || strings.HasSuffix(domain, ".gouv.fr") || strings.Contains(domain, ".gov.") || strings.HasSuffix(domain, ".mil") {
		return "government_or_public"
	}
	if strings.HasSuffix(domain, ".edu") || strings.HasSuffix(domain, ".ac.uk") {
		return "educational"
	}
	return "corporate"
}

func inferSector(name, domain string) string {
	hay := strings.ToLower(name + " " + domain)
	switch {
	case containsAny(hay, "bank", "banque", "paribas", "credit", "finance", "capital", "insur", "axa", "allianz", "hsbc", "societegenerale"):
		return "Banking & Financial Services"
	case containsAny(hay, "airbus", "thales", "safran", "defense", "defence", "aero", "space", "dassault", "naval"):
		return "Aerospace & Defense"
	case containsAny(hay, "edf", "engie", "energy", "energie", "iberdrola", "total", "grid", "power", "nuclear", "solar"):
		return "Energy & Utilities"
	case containsAny(hay, "sncf", "rail", "mobility", "transport", "transit", "airlines", "logistics"):
		return "Rail & Mobility"
	case containsAny(hay, "telecom", "orange", "vodafone", "telefonica", "telco", "network"):
		return "Telecommunications"
	case containsAny(hay, "pharma", "health", "sanofi", "bio", "med", "hospital"):
		return "Healthcare & Life Sciences"
	case containsAny(hay, "cloud", "cyber", "software", "tech", "ai", "data", "digital"):
		return "Technology & Cloud"
	default:
		return "Enterprise"
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func asIntVal(v any) int {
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

func strFromMap(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}
