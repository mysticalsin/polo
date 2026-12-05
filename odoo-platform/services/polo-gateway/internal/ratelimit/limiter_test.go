package ratelimit

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestLimiterFailClosedInProduction(t *testing.T) {
	// Production limiter without Redis MUST fail closed (503)!
	prodLimiter := NewLimiter(nil, true)
	_, err := prodLimiter.CheckAPI(context.Background(), 1, "u1", "127.0.0.1", 60, time.Minute)
	if !errors.Is(err, ErrRateLimiterUnavailable) {
		t.Fatalf("expected ErrRateLimiterUnavailable in fail-closed prod mode, got %v", err)
	}

	rec := httptest.NewRecorder()
	blocked := WriteRateLimitResponse(rec, Result{}, err)
	if !blocked || rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected HTTP 503 on fail-closed rate limiter error, got blocked=%v status=%d", blocked, rec.Code)
	}
}

func TestLimiterDualMCPLimits60MinAnd600Hour(t *testing.T) {
	lim := NewLimiter(nil, false)
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	lim.SetClock(func() time.Time { return now })

	ctx := context.Background()
	keyHash := "abc123keyhash"

	// 1. 60 requests in minute 0 allowed, 61st denied with Retry-After!
	for i := 1; i <= 60; i++ {
		res, err := lim.CheckMCP(ctx, keyHash)
		if err != nil || !res.Allowed {
			t.Fatalf("request %d should be allowed, got res=%+v err=%v", i, res, err)
		}
	}
	deniedMin, err := lim.CheckMCP(ctx, keyHash)
	if err != nil || deniedMin.Allowed {
		t.Fatalf("61st request in 1 minute must be denied, got res=%+v err=%v", deniedMin, err)
	}
	rec := httptest.NewRecorder()
	WriteRateLimitResponse(rec, deniedMin, nil)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected HTTP 429 with Retry-After, got status=%d Retry-After=%q", rec.Code, rec.Header().Get("Retry-After"))
	}

	// 2. Advance 65s per batch for 9 more batches -> 600 total in the hour; 601st denied by hourly cap!
	for batch := 1; batch < 10; batch++ {
		now = now.Add(65 * time.Second)
		for i := 1; i <= 60; i++ {
			res, err := lim.CheckMCP(ctx, keyHash)
			if err != nil || !res.Allowed {
				t.Fatalf("batch %d req %d should be allowed (total=%d), got res=%+v err=%v", batch, i, batch*60+i, res, err)
			}
		}
	}
	// Advance past minute window (65s) while staying inside the 1-hour window -> minute has 60 quota, hour has 0!
	now = now.Add(65 * time.Second)
	deniedHr, err := lim.CheckMCP(ctx, keyHash)
	if err != nil || deniedHr.Allowed {
		t.Fatalf("601st request in 1 hour must be denied by hourly cap, got res=%+v err=%v", deniedHr, err)
	}
}

func TestLimiterPublicSign10PerHour(t *testing.T) {
	lim := NewLimiter(nil, false)
	ctx := context.Background()
	for i := 1; i <= 10; i++ {
		res, err := lim.CheckPublicSign(ctx, "203.0.113.10")
		if err != nil || !res.Allowed {
			t.Fatalf("public sign %d should be allowed, got %+v %v", i, res, err)
		}
	}
	res, err := lim.CheckPublicSign(ctx, "203.0.113.10")
	if err != nil || res.Allowed {
		t.Fatalf("11th public sign request per IP/hr must be blocked")
	}
}
