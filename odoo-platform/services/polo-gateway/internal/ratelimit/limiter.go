package ratelimit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

var (
	// ErrRateLimiterUnavailable is returned in fail-closed production mode when Redis is unreachable.
	ErrRateLimiterUnavailable = errors.New("rate limiter backend unavailable (fail-closed)")
)

const (
	MCPPerMinuteLimit = 60
	MCPPerHourLimit   = 600
	PublicSignPerHour = 10
)

// Result summarizes a single sliding-window rate limit decision.
type Result struct {
	Allowed    bool
	Limit      int
	Remaining  int
	RetryAfter time.Duration
	ResetAt    time.Time
}

// Limiter provides Redis-backed sliding-window rate limiting with fail-closed production semantics
// and a high-concurrency sharded in-memory fallback strictly for development/test.
type Limiter struct {
	redis      *redis.Client
	failClosed bool
	nowFn      func() time.Time

	shards [256]localShard
}

type localShard struct {
	mu      sync.Mutex
	entries map[string]*windowState
}

type windowState struct {
	// Ring buffer of timestamps (unix nano) for exact sliding-window semantics.
	stamps []int64
}

// slidingWindowLua atomically prunes expired entries, checks count, and inserts a new member if allowed.
// Returns {allowed (1|0), count, oldestScoreMs}.
var slidingWindowLua = redis.NewScript(`
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]

redis.call('ZREMRANGEBYSCORE', key, '-inf', now_ms - window_ms)
local count = redis.call('ZCARD', key)
if count >= limit then
  local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
  local oldest_ms = now_ms
  if #oldest >= 2 then
    oldest_ms = tonumber(oldest[2])
  end
  return {0, count, oldest_ms}
end
redis.call('ZADD', key, now_ms, member)
redis.call('PEXPIRE', key, window_ms + 1000)
return {1, count + 1, now_ms}
`)

// NewLimiter constructs a rate limiter. When failClosed is true (production/staging),
// any nil or failing Redis connection fails closed with ErrRateLimiterUnavailable (HTTP 503).
func NewLimiter(redisClient *redis.Client, failClosed bool) *Limiter {
	l := &Limiter{
		redis:      redisClient,
		failClosed: failClosed,
		nowFn:      time.Now,
	}
	for i := range l.shards {
		l.shards[i].entries = make(map[string]*windowState)
	}
	return l
}

// SetClock overrides time.Now for deterministic unit tests.
func (l *Limiter) SetClock(fn func() time.Time) {
	l.nowFn = fn
}

// Allow checks and records a single request against a sliding window.
func (l *Limiter) Allow(ctx context.Context, key string, limit int, window time.Duration) (Result, error) {
	if limit <= 0 {
		return Result{Allowed: false, Limit: 0, RetryAfter: window}, nil
	}
	now := l.nowFn()
	if l.redis != nil {
		res, err := l.allowRedis(ctx, key, limit, window, now)
		if err == nil {
			return res, nil
		}
		if l.failClosed {
			return Result{}, fmt.Errorf("%w: %v", ErrRateLimiterUnavailable, err)
		}
		// Non-production fallback to local sliding window
	} else if l.failClosed {
		return Result{}, ErrRateLimiterUnavailable
	}

	return l.allowLocal(key, limit, window, now), nil
}

func (l *Limiter) allowRedis(ctx context.Context, key string, limit int, window time.Duration, now time.Time) (Result, error) {
	nowMS := now.UnixMilli()
	windowMS := window.Milliseconds()
	if windowMS <= 0 {
		windowMS = 1000
	}
	member := fmt.Sprintf("%d:%d", now.UnixNano(), fnvHash(key))
	raw, err := slidingWindowLua.Run(ctx, l.redis, []string{"polo:rl:" + key}, nowMS, windowMS, limit, member).Slice()
	if err != nil {
		return Result{}, err
	}
	allowed := toInt64(raw[0]) == 1
	count := int(toInt64(raw[1]))
	oldestMS := toInt64(raw[2])

	remaining := limit - count
	if remaining < 0 {
		remaining = 0
	}
	var retryAfter time.Duration
	resetAt := now.Add(window)
	if !allowed {
		elapsed := nowMS - oldestMS
		waitMS := windowMS - elapsed
		if waitMS < 1000 {
			waitMS = 1000
		}
		retryAfter = time.Duration(waitMS) * time.Millisecond
		resetAt = now.Add(retryAfter)
	}
	return Result{
		Allowed:    allowed,
		Limit:      limit,
		Remaining:  remaining,
		RetryAfter: retryAfter,
		ResetAt:    resetAt,
	}, nil
}

func (l *Limiter) allowLocal(key string, limit int, window time.Duration, now time.Time) Result {
	idx := fnvHash(key) & 255
	shard := &l.shards[idx]
	nowNano := now.UnixNano()
	cutoff := nowNano - window.Nanoseconds()

	shard.mu.Lock()
	defer shard.mu.Unlock()

	st, ok := shard.entries[key]
	if !ok {
		capHint := limit
		if capHint > 256 {
			capHint = 256
		}
		st = &windowState{stamps: make([]int64, 0, capHint)}
		shard.entries[key] = st
	}

	// Prune expired timestamps (stamps are monotonically ordered for steady clocks).
	pruneIdx := 0
	for pruneIdx < len(st.stamps) && st.stamps[pruneIdx] <= cutoff {
		pruneIdx++
	}
	if pruneIdx > 0 {
		if pruneIdx == len(st.stamps) {
			st.stamps = st.stamps[:0]
		} else {
			copy(st.stamps, st.stamps[pruneIdx:])
			st.stamps = st.stamps[:len(st.stamps)-pruneIdx]
		}
	}

	if len(st.stamps) >= limit {
		oldest := st.stamps[0]
		wait := time.Duration(oldest+window.Nanoseconds()-nowNano) * time.Nanosecond
		if wait < time.Second {
			wait = time.Second
		}
		return Result{
			Allowed:    false,
			Limit:      limit,
			Remaining:  0,
			RetryAfter: wait,
			ResetAt:    now.Add(wait),
		}
	}

	st.stamps = append(st.stamps, nowNano)
	remaining := limit - len(st.stamps)
	if remaining < 0 {
		remaining = 0
	}
	return Result{
		Allowed:   true,
		Limit:     limit,
		Remaining: remaining,
		ResetAt:   now.Add(window),
	}
}

// CheckAPI partitions by u:<company>:<user> for authenticated actors and ip:<ip> for anonymous callers.
func (l *Limiter) CheckAPI(ctx context.Context, companyID int, userID, clientIP string, limit int, window time.Duration) (Result, error) {
	var key string
	if userID != "" && companyID > 0 {
		key = fmt.Sprintf("u:%d:%s", companyID, userID)
	} else {
		key = "ip:" + clientIP
	}
	return l.Allow(ctx, key, limit, window)
}

// CheckPublicSign enforces the hardened 10 req/IP/hour rate limit on /sign/:token.
func (l *Limiter) CheckPublicSign(ctx context.Context, clientIP string) (Result, error) {
	return l.Allow(ctx, "sign:ip:"+clientIP, PublicSignPerHour, time.Hour)
}

// CheckMCP enforces dual sliding-window limits per API key hash:
// 60 req/min AND 600 req/hour. Both must pass.
func (l *Limiter) CheckMCP(ctx context.Context, keyHash string) (Result, error) {
	return l.CheckMCPWithLimits(ctx, keyHash, MCPPerMinuteLimit, MCPPerHourLimit)
}

// CheckMCPWithLimits allows custom minute/hour thresholds (handy for testing/benchmarking).
func (l *Limiter) CheckMCPWithLimits(ctx context.Context, keyHash string, perMinute, perHour int) (Result, error) {
	minRes, err := l.Allow(ctx, "mcp:min:"+keyHash, perMinute, time.Minute)
	if err != nil {
		return Result{}, err
	}
	if !minRes.Allowed {
		return minRes, nil
	}
	hrRes, err := l.Allow(ctx, "mcp:hr:"+keyHash, perHour, time.Hour)
	if err != nil {
		return Result{}, err
	}
	if !hrRes.Allowed {
		return hrRes, nil
	}
	// Return the tighter remaining quota in headers.
	if hrRes.Remaining < minRes.Remaining {
		return hrRes, nil
	}
	return minRes, nil
}

// WriteHeaders attaches standard X-RateLimit-* and Retry-After headers.
func WriteHeaders(w http.ResponseWriter, res Result) {
	w.Header().Set("X-RateLimit-Limit", strconv.Itoa(res.Limit))
	w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(res.Remaining))
	w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(res.ResetAt.Unix(), 10))
	if !res.Allowed {
		secs := int(math.Ceil(res.RetryAfter.Seconds()))
		if secs < 1 {
			secs = 1
		}
		w.Header().Set("Retry-After", strconv.Itoa(secs))
	}
}

// WriteRateLimitResponse writes HTTP 429 Too Many Requests or HTTP 503 on fail-closed Redis error.
func WriteRateLimitResponse(w http.ResponseWriter, res Result, err error) bool {
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error":   "rate_limiter_unavailable",
			"message": "Rate limiter unavailable (fail-closed)",
		})
		return true
	}
	WriteHeaders(w, res)
	if !res.Allowed {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		secs := int(math.Ceil(res.RetryAfter.Seconds()))
		if secs < 1 {
			secs = 1
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error":      "rate_limit_exceeded",
			"message":    "Too many requests; retry after the indicated interval",
			"retryAfter": secs,
		})
		return true
	}
	return false
}

func fnvHash(s string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return h.Sum64()
}

func toInt64(v any) int64 {
	switch tv := v.(type) {
	case int64:
		return tv
	case int:
		return int64(tv)
	case string:
		n, _ := strconv.ParseInt(tv, 10, 64)
		return n
	default:
		return 0
	}
}
