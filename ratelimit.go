package main

import (
	"net/http"
	"sync"
	"time"
)

const (
	// defaultMaxRateLimitKeys caps the number of client keys tracked per
	// limiter. Each entry is a map key plus a small struct; the cap keeps the
	// limiter well inside the container's GOMEMLIMIT=15MiB even when a flood
	// of distinct IPs hits an endpoint.
	defaultMaxRateLimitKeys = 1024
	// maxRateLimitPruneInterval bounds how long stale buckets can linger: the
	// table is swept at least this often regardless of the bucket TTL.
	maxRateLimitPruneInterval = time.Minute
)

type tokenBucket struct {
	tokens   float64
	lastSeen time.Time
}

type ipRateLimiter struct {
	mu         sync.Mutex
	rate       float64
	burst      float64
	ttl        time.Duration
	maxKeys    int
	pruneEvery time.Duration
	buckets    map[string]*tokenBucket
	lastPrune  time.Time
}

func newIPRateLimiter(rate float64, burst int, ttl time.Duration) *ipRateLimiter {
	return newIPRateLimiterWithMaxKeys(rate, burst, ttl, defaultMaxRateLimitKeys)
}

func newIPRateLimiterWithMaxKeys(rate float64, burst int, ttl time.Duration, maxKeys int) *ipRateLimiter {
	pruneEvery := maxRateLimitPruneInterval
	if ttl > 0 && ttl < pruneEvery {
		pruneEvery = ttl
	}
	return &ipRateLimiter{
		rate:       rate,
		burst:      float64(burst),
		ttl:        ttl,
		maxKeys:    maxKeys,
		pruneEvery: pruneEvery,
		buckets:    make(map[string]*tokenBucket),
		lastPrune:  time.Now(),
	}
}

func (l *ipRateLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.ttl > 0 && now.Sub(l.lastPrune) >= l.pruneEvery {
		l.pruneLocked(now)
	}

	b, ok := l.buckets[key]
	if !ok {
		if l.burst < 1 {
			return false
		}
		if l.maxKeys > 0 && len(l.buckets) >= l.maxKeys {
			// Table is full: sweep stale buckets before deciding, then fail
			// closed for new keys rather than growing past maxKeys.
			l.pruneLocked(now)
			if len(l.buckets) >= l.maxKeys {
				return false
			}
		}
		l.buckets[key] = &tokenBucket{
			tokens:   l.burst - 1,
			lastSeen: now,
		}
		return true
	}

	elapsed := now.Sub(b.lastSeen).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * l.rate
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.lastSeen = now
	}

	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (l *ipRateLimiter) pruneLocked(now time.Time) {
	for key, b := range l.buckets {
		if now.Sub(b.lastSeen) > l.ttl {
			delete(l.buckets, key)
		}
	}
	l.lastPrune = now
}

func limitByClientIP(lmt *ipRateLimiter, clientIP func(*http.Request) string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := ""
		if clientIP != nil {
			ip = clientIP(r)
		}
		if ip == "" {
			ip = r.RemoteAddr
		}
		if !lmt.allow(ip, time.Now()) {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}
