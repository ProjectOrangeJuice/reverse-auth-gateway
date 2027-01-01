package main

import (
	"gateway/web"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGetTrustedProxiesAcceptsIPsAndCIDRs(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", "10.0.0.1, 100.64.0.0/10, invalid")

	proxies := getTrustedProxies()
	if len(proxies) != 2 {
		t.Fatalf("expected two valid trusted proxies, got %#v", proxies)
	}
	if proxies[0] != "10.0.0.1" || proxies[1] != "100.64.0.0/10" {
		t.Fatalf("unexpected trusted proxies: %#v", proxies)
	}
}

func TestGetTrustedProxiesDefaultsToPrivateRanges(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", "")

	proxies := getTrustedProxies()
	if len(proxies) == 0 {
		t.Fatal("expected default trusted proxy ranges")
	}
	if proxies[0] != "10.0.0.0/8" {
		t.Fatalf("unexpected first default proxy range: %#v", proxies)
	}
}

func TestListenAddrDefaultAndValidation(t *testing.T) {
	t.Setenv("PORT", "")
	addr, err := listenAddr()
	if err != nil {
		t.Fatalf("default port: %v", err)
	}
	if addr != ":9090" {
		t.Fatalf("expected :9090, got %q", addr)
	}

	t.Setenv("PORT", "8080")
	addr, err = listenAddr()
	if err != nil {
		t.Fatalf("valid port: %v", err)
	}
	if addr != ":8080" {
		t.Fatalf("expected :8080, got %q", addr)
	}

	for _, bad := range []string{"0", "-1", "65536", "abc", "80abc"} {
		t.Setenv("PORT", bad)
		if _, err := listenAddr(); err == nil {
			t.Fatalf("expected error for PORT=%q", bad)
		}
	}
}

func TestHealthHandlerOK(t *testing.T) {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	healthHandler(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", w.Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	handler := securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/x", nil))

	if w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff, headers=%v", w.Header())
	}
	if w.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing frame deny")
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("expected frame-ancestors in CSP, got %q", w.Header().Get("Content-Security-Policy"))
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control no-store")
	}
}

func TestRecoverMiddleware(t *testing.T) {
	handler := recoverMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("boom")
	}))

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/panic", nil))

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on panic, got %d", w.Code)
	}
}

func TestStaticCSSHandlerServesFileAndBlocksDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "style.css"), []byte("body{color:red}"), 0600); err != nil {
		t.Fatalf("write css: %v", err)
	}

	handler := staticCSSHandler(dir)

	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/css/style.css", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 for style.css, got %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "body{color:red}") {
		t.Fatalf("unexpected css body: %q", w.Body.String())
	}

	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/css/", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for directory listing, got %d", w.Code)
	}

	w = httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/css/missing.css", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing file, got %d", w.Code)
	}
}

func TestIPRateLimiterRefillBurstAndPrune(t *testing.T) {
	lmt := newIPRateLimiter(2, 2, time.Hour)
	now := time.Now()

	if !lmt.allow("203.0.113.10", now) {
		t.Fatal("expected first burst token allowed")
	}
	if !lmt.allow("203.0.113.10", now) {
		t.Fatal("expected second burst token allowed")
	}
	if lmt.allow("203.0.113.10", now) {
		t.Fatal("expected third immediate request rejected")
	}
	// After 500ms at 2 req/sec, 1 token should be refilled.
	if !lmt.allow("203.0.113.10", now.Add(500*time.Millisecond)) {
		t.Fatal("expected token refill after 500ms")
	}
	if lmt.allow("203.0.113.10", now.Add(500*time.Millisecond)) {
		t.Fatal("expected bucket empty again after consuming refilled token")
	}
	// After TTL+1s, lazy prune should drop the stale entry.
	lmt.allow("203.0.113.20", now.Add(time.Hour+time.Second))
	lmt.mu.Lock()
	_, exists := lmt.buckets["203.0.113.10"]
	lmt.mu.Unlock()
	if exists {
		t.Fatal("expected stale bucket to be pruned after TTL")
	}
}

func TestLimitByClientIPKeysOnHeaderNotRemoteAddr(t *testing.T) {
	lmt := newIPRateLimiter(1, 1, time.Hour)
	clientIP := func(r *http.Request) string {
		if ip := web.RealClientIP(r, "X-Gateway-Client-IP"); ip != "" {
			return ip
		}
		return r.RemoteAddr
	}

	handler := limitByClientIP(lmt, clientIP, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	hit := func(remote, header string) int {
		req := httptest.NewRequest(http.MethodGet, "/unlock", nil)
		req.RemoteAddr = remote
		if header != "" {
			req.Header.Set("X-Gateway-Client-IP", header)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w.Code
	}

	if code := hit("10.0.0.1:12345", "203.0.113.10"); code != http.StatusOK {
		t.Fatalf("first visitor: expected 200, got %d", code)
	}
	if code := hit("10.0.0.1:12345", "203.0.113.10"); code != http.StatusTooManyRequests {
		t.Fatalf("same visitor: expected 429, got %d", code)
	}
	if code := hit("10.0.0.1:12345", "203.0.113.99"); code != http.StatusOK {
		t.Fatalf("different visitor sharing proxy hop: expected 200, got %d", code)
	}
}

func TestProbeHealth(t *testing.T) {
	healthy := httptest.NewServer(http.HandlerFunc(healthHandler))
	defer healthy.Close()
	if err := probeHealth(healthy.URL+"/health", time.Second); err != nil {
		t.Fatalf("healthy endpoint: %v", err)
	}

	unhealthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer unhealthy.Close()
	if err := probeHealth(unhealthy.URL+"/health", time.Second); err == nil {
		t.Fatal("expected an error for a non-200 health response")
	}

	closed := httptest.NewServer(http.HandlerFunc(healthHandler))
	url := closed.URL + "/health"
	closed.Close()
	if err := probeHealth(url, 200*time.Millisecond); err == nil {
		t.Fatal("expected an error when nothing is listening")
	}
}

func TestIPRateLimiterMaxKeysFailsClosed(t *testing.T) {
	lmt := newIPRateLimiterWithMaxKeys(1, 1, time.Hour, 2)
	now := time.Now()

	if !lmt.allow("203.0.113.1", now) || !lmt.allow("203.0.113.2", now) {
		t.Fatal("expected both keys below the cap to be allowed")
	}
	if lmt.allow("203.0.113.3", now) {
		t.Fatal("expected a new key beyond maxKeys to be refused (fail closed)")
	}
	if !lmt.allow("203.0.113.1", now.Add(2*time.Second)) {
		t.Fatal("expected tracked keys to keep working while the table is full")
	}
	// Past the TTL the stale buckets are swept and new keys fit again.
	if !lmt.allow("203.0.113.4", now.Add(time.Hour+time.Second)) {
		t.Fatal("expected a new key to be allowed after stale buckets were pruned")
	}
}
