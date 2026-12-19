package main

import (
	"net/http"
	"sync"
	"time"
)

type tokenBucket struct {
	tokens   float64
	lastSeen time.Time
}

type ipRateLimiter struct {
	mu        sync.Mutex
	rate      float64
	burst     float64
	ttl       time.Duration
	buckets   map[string]*tokenBucket
	lastPrune time.Time
}

func newIPRateLimiter(rate float64, burst int, ttl time.Duration) *ipRateLimiter {
	return &ipRateLimiter{
		rate:      rate,
		burst:     float64(burst),
		ttl:       ttl,
		buckets:   make(map[string]*tokenBucket),
		lastPrune: time.Now(),
	}
}

func (l *ipRateLimiter) allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.ttl > 0 && (now.Sub(l.lastPrune) >= l.ttl || (len(l.buckets) > 1024 && now.Sub(l.lastPrune) >= time.Minute)) {
		l.pruneLocked(now)
	}

	b, ok := l.buckets[key]
	if !ok {
		if l.burst < 1 {
			return false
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
