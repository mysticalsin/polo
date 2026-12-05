package webhooks

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/mysticalsin/polo/odoo-platform/services/polo-gateway/internal/metrics"
)

const (
	MaxOutboundRetries      = 5
	AutoDisableFailureLimit = 10
)

var (
	ErrSSRFBlocked       = errors.New("SSRF blocked: destination resolves to private, loopback, link-local, or metadata IP")
	ErrInvalidWebhookURL = errors.New("invalid outbound webhook URL")
	ErrSubscriptionOff   = errors.New("webhook subscription is disabled")
)

var blockedCIDRs []*net.IPNet

func init() {
	cidrs := []string{
		"0.0.0.0/8",          // RFC 1122 unspecified
		"10.0.0.0/8",         // RFC 1918 private
		"100.64.0.0/10",      // RFC 6598 CGNAT
		"127.0.0.0/8",        // RFC 1122 loopback
		"169.254.0.0/16",     // RFC 3927 link-local + AWS/Azure/GCP metadata (169.254.169.254)
		"172.16.0.0/12",      // RFC 1918 private
		"192.0.0.0/24",       // IETF protocol assignments
		"192.0.2.0/24",       // TEST-NET-1
		"192.168.0.0/16",     // RFC 1918 private
		"198.18.0.0/15",      // Benchmarking
		"198.51.100.0/24",    // TEST-NET-2
		"203.0.113.0/24",     // TEST-NET-3
		"224.0.0.0/4",        // Multicast
		"240.0.0.0/4",        // Reserved / broadcast
		"::/128",             // IPv6 unspecified
		"::1/128",            // IPv6 loopback
		"fc00::/7",           // IPv6 Unique Local (ULA)
		"fe80::/10",          // IPv6 Link-Local
		"ff00::/8",           // IPv6 Multicast
	}
	for _, c := range cidrs {
		_, network, err := net.ParseCIDR(c)
		if err == nil {
			blockedCIDRs = append(blockedCIDRs, network)
		}
	}
}

// IsBlockedIP returns true if ip is loopback, RFC1918, link-local, cloud metadata,
// CGNAT, IPv6 ULA, unspecified, multicast, or an IPv4-mapped IPv6 address targeting any of those.
func IsBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	for _, network := range blockedCIDRs {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// ValidateWebhookURL statically checks scheme, credentials, host, and literal IP blocks.
func ValidateWebhookURL(rawURL string, allowHTTP bool) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("%w: %s", ErrInvalidWebhookURL, rawURL)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(allowHTTP && scheme == "http") {
		return nil, fmt.Errorf("%w: HTTPS is strictly required (got %q)", ErrInvalidWebhookURL, u.Scheme)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: embedded userinfo is forbidden", ErrInvalidWebhookURL)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("%w: empty hostname", ErrInvalidWebhookURL)
	}
	lowerHost := strings.ToLower(host)
	if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") || strings.HasSuffix(lowerHost, ".internal") || lowerHost == "metadata.google.internal" {
		return nil, fmt.Errorf("%w: blocked host %q", ErrSSRFBlocked, host)
	}
	if ip := net.ParseIP(host); ip != nil && IsBlockedIP(ip) {
		return nil, fmt.Errorf("%w: %s", ErrSSRFBlocked, ip.String())
	}
	return u, nil
}

// SignOutboundWebhook computes the canonical frozen payload signature:
// X-Polo-Signature: t=<unix>,v1=<hex(HMAC-SHA256(secret, "<t>.<rawBody>"))>.
func SignOutboundWebhook(secret string, ts int64, rawBody []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(ts, 10)))
	mac.Write([]byte("."))
	mac.Write(rawBody)
	return fmt.Sprintf("t=%d,v1=%s", ts, hex.EncodeToString(mac.Sum(nil)))
}

// Subscription represents an outbound webhook target tracked for auto-disable after 10 failures.
type Subscription struct {
	ID                  string
	CompanyID           int
	TargetURL           string
	SigningSecret       string
	Active              bool
	ConsecutiveFailures int
}

// DeliveryResult summarizes a single outbound webhook dispatch outcome.
type DeliveryResult struct {
	DeliveryID          string
	SubscriptionID      string
	StatusCode          int
	Attempts            int
	Delivered           bool
	SSRFBlocked         bool
	SubscriptionActive  bool
	ConsecutiveFailures int
	SignatureHeader     string
	Error               error
}

// Dispatcher executes SSRF-pinned, HMAC-signed outbound webhook fan-outs with exponential backoff
// retries (up to 5) and automatic subscription deactivation after 10 consecutive failures.
type Dispatcher struct {
	client          *http.Client
	metrics         *metrics.Registry
	maxRetries      int
	baseBackoff     time.Duration
	autoDisableAt   int
	allowHTTPInTest bool

	mu   sync.Mutex
	subs map[string]*Subscription
}

// DispatcherOptions configures the outbound webhook dispatcher.
type DispatcherOptions struct {
	Metrics           *metrics.Registry
	MaxRetries        int
	BaseBackoff       time.Duration
	AutoDisableAt     int
	Timeout           time.Duration
	AllowPrivateInTest bool // MUST stay false in production; only set in isolated loopback benchmark/delivery tests
}

// NewDispatcher constructs an SSRF-pinned outbound webhook dispatcher whose net.Dialer.Control
// validates the resolved socket IP at TCP connect time (eliminating DNS-rebinding TOCTOU!).
func NewDispatcher(opts DispatcherOptions) *Dispatcher {
	maxRetries := opts.MaxRetries
	if maxRetries <= 0 {
		maxRetries = MaxOutboundRetries
	}
	baseBackoff := opts.BaseBackoff
	if baseBackoff <= 0 {
		baseBackoff = 100 * time.Millisecond
	}
	autoDisableAt := opts.AutoDisableAt
	if autoDisableAt <= 0 {
		autoDisableAt = AutoDisableFailureLimit
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	if !opts.AllowPrivateInTest {
		dialer.Control = func(network, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return fmt.Errorf("%w: malformed dial address %q", ErrSSRFBlocked, address)
			}
			ip := net.ParseIP(host)
			if IsBlockedIP(ip) {
				return fmt.Errorf("%w: connect-time blocked IP %s", ErrSSRFBlocked, host)
			}
			return nil
		}
	}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid address %q", ErrSSRFBlocked, addr)
			}
			if !opts.AllowPrivateInTest {
				ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
				if err != nil {
					return nil, err
				}
				if len(ips) == 0 {
					return nil, fmt.Errorf("%w: no DNS records for %q", ErrSSRFBlocked, host)
				}
				var pinnedIP net.IP
				for _, ipAddr := range ips {
					if IsBlockedIP(ipAddr.IP) {
						return nil, fmt.Errorf("%w: DNS resolved %q to blocked IP %s", ErrSSRFBlocked, host, ipAddr.IP.String())
					}
					if pinnedIP == nil {
						pinnedIP = ipAddr.IP
					}
				}
				return dialer.DialContext(ctx, network, net.JoinHostPort(pinnedIP.String(), port))
			}
			return dialer.DialContext(ctx, network, addr)
		},
		MaxIdleConns:        128,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     60 * time.Second,
	}

	httpClient := &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			// Strictly forbid HTTP redirects to prevent SSRF redirect bypasses.
			return http.ErrUseLastResponse
		},
	}

	return &Dispatcher{
		client:          httpClient,
		metrics:         opts.Metrics,
		maxRetries:      maxRetries,
		baseBackoff:     baseBackoff,
		autoDisableAt:   autoDisableAt,
		allowHTTPInTest: opts.AllowPrivateInTest,
		subs:            make(map[string]*Subscription),
	}
}

// RegisterSubscription stores or updates a tracked outbound subscription.
func (d *Dispatcher) RegisterSubscription(sub Subscription) {
	cp := sub
	d.mu.Lock()
	d.subs[sub.ID] = &cp
	d.mu.Unlock()
}

// GetSubscription retrieves a snapshot of a subscription's failure count and active state.
func (d *Dispatcher) GetSubscription(id string) (Subscription, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	s, ok := d.subs[id]
	if !ok {
		return Subscription{}, false
	}
	return *s, true
}

// Dispatch signs the frozen payload once, validates SSRF at both URL and TCP connect time,
// retries with exponential backoff up to maxRetries, and auto-disables after 10 consecutive failures.
func (d *Dispatcher) Dispatch(ctx context.Context, sub *Subscription, eventType string, rawBody []byte) DeliveryResult {
	deliveryID := uuid.NewString()
	res := DeliveryResult{
		DeliveryID:     deliveryID,
		SubscriptionID: sub.ID,
	}

	d.mu.Lock()
	tracked, exists := d.subs[sub.ID]
	if !exists {
		cp := *sub
		tracked = &cp
		d.subs[sub.ID] = tracked
	}
	if !tracked.Active {
		res.SubscriptionActive = false
		res.ConsecutiveFailures = tracked.ConsecutiveFailures
		res.Error = ErrSubscriptionOff
		d.mu.Unlock()
		return res
	}
	d.mu.Unlock()

	if !d.allowHTTPInTest {
		if _, err := ValidateWebhookURL(sub.TargetURL, false); err != nil {
			res.SSRFBlocked = errors.Is(err, ErrSSRFBlocked)
			res.Error = err
			if res.SSRFBlocked && d.metrics != nil {
				d.metrics.IncWebhookOutSSRFBlock()
			}
			d.recordFailure(sub.ID, &res)
			return res
		}
	}

	ts := time.Now().Unix()
	sigHeader := SignOutboundWebhook(sub.SigningSecret, ts, rawBody)
	res.SignatureHeader = sigHeader

	var lastErr error
	for attempt := 1; attempt <= d.maxRetries; attempt++ {
		res.Attempts = attempt
		if d.metrics != nil {
			d.metrics.IncWebhookOut()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, sub.TargetURL, bytes.NewReader(rawBody))
		if err != nil {
			lastErr = err
			break
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "Polo-PreSales-Webhook/2.0")
		req.Header.Set("X-Polo-Event", eventType)
		req.Header.Set("X-Polo-Delivery-Id", deliveryID)
		req.Header.Set("X-Polo-Signature", sigHeader)
		req.Header.Set("X-BidStack-Signature", sigHeader)

		resp, err := d.client.Do(req)
		if err != nil {
			lastErr = err
			if errors.Is(err, ErrSSRFBlocked) || strings.Contains(err.Error(), ErrSSRFBlocked.Error()) {
				res.SSRFBlocked = true
				if d.metrics != nil {
					d.metrics.IncWebhookOutSSRFBlock()
				}
				break // never retry SSRF-blocked destinations
			}
		} else {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			res.StatusCode = resp.StatusCode
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				d.recordSuccess(sub.ID, &res)
				return res
			}
			lastErr = fmt.Errorf("webhook target returned HTTP %d", resp.StatusCode)
			// Redirects (3xx) are blocked and non-retryable.
			if resp.StatusCode >= 300 && resp.StatusCode < 400 {
				break
			}
		}

		if attempt < d.maxRetries {
			backoff := d.baseBackoff * time.Duration(1<<(attempt-1))
			select {
			case <-ctx.Done():
				lastErr = ctx.Err()
				attempt = d.maxRetries
			case <-time.After(backoff):
			}
		}
	}

	res.Error = lastErr
	d.recordFailure(sub.ID, &res)
	return res
}

func (d *Dispatcher) recordSuccess(subID string, res *DeliveryResult) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if s, ok := d.subs[subID]; ok {
		s.ConsecutiveFailures = 0
		res.ConsecutiveFailures = 0
		res.SubscriptionActive = s.Active
	}
	res.Delivered = true
}

func (d *Dispatcher) recordFailure(subID string, res *DeliveryResult) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if s, ok := d.subs[subID]; ok {
		s.ConsecutiveFailures++
		if s.ConsecutiveFailures >= d.autoDisableAt {
			s.Active = false
		}
		res.ConsecutiveFailures = s.ConsecutiveFailures
		res.SubscriptionActive = s.Active
	}
	res.Delivered = false
}
