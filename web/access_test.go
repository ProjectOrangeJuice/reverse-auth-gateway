package web

import (
	"encoding/json"
	"html/template"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type legacyPersistedAuthed struct {
	IP              string            `json:"ip"`
	AuthedTime      time.Time         `json:"authed_time"`
	Session         string            `json:"session"`
	LastAccess      string            `json:"last_access"`
	DomainsAccessed []string          `json:"domains_accessed"`
	Requests        map[time.Time]int `json:"requests"`
}

func TestAccessPageSetsSessionCookieForAuthorizedIP(t *testing.T) {
	h := newTestHandlers()
	h.granted["203.0.113.10"] = &authed{
		IP:         "203.0.113.10",
		AuthedTime: time.Now(),
		Session:    "session-token",
	}

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/access", nil)
	req.RemoteAddr = "203.0.113.10:12345"

	h.AccessPage(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d", http.StatusOK, w.Code)
	}

	setCookie := w.Header().Get("Set-Cookie")
	if !strings.Contains(setCookie, "gateway_session=session-token") {
		t.Fatalf("expected gateway session cookie, got %q", setCookie)
	}
}

func TestAccessPageDoesNotSetSessionCookieForExistingValidSession(t *testing.T) {
	h := newTestHandlers()
	h.granted["203.0.113.10"] = &authed{
		IP:         "203.0.113.10",
		AuthedTime: time.Now(),
		Session:    "session-token",
	}

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/access", nil)
	req.RemoteAddr = "198.51.100.20:12345"
	req.AddCookie(&http.Cookie{Name: "gateway_session", Value: "session-token"})

	h.AccessPage(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status %d, got %d", http.StatusOK, w.Code)
	}
	if setCookie := w.Header().Get("Set-Cookie"); setCookie != "" {
		t.Fatalf("expected no refreshed cookie for existing session, got %q", setCookie)
	}
}

func TestAccessPageDoesNotSetSessionCookieForUnauthorizedIP(t *testing.T) {
	h := newTestHandlers()

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/access", nil)
	req.RemoteAddr = "198.51.100.20:12345"

	h.AccessPage(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, w.Code)
	}
	if setCookie := w.Header().Get("Set-Cookie"); setCookie != "" {
		t.Fatalf("expected no cookie for unauthorized request, got %q", setCookie)
	}
}

func TestAddGrantedReusesExistingSessionForIP(t *testing.T) {
	h := newTestHandlers()
	h.persistFile = filepath.Join(t.TempDir(), "missing", "granted.json")

	first, err := h.addGranted("203.0.113.10")
	if err != nil {
		t.Fatalf("first addGranted failed: %v", err)
	}
	firstSession := first.Session
	firstAuthedAt := first.AuthedTime

	time.Sleep(time.Millisecond)

	second, err := h.addGranted("203.0.113.10")
	if err != nil {
		t.Fatalf("second addGranted failed: %v", err)
	}

	if second != first {
		t.Fatal("expected repeat grant to reuse existing record")
	}
	if second.Session != firstSession {
		t.Fatalf("expected session %q to be reused, got %q", firstSession, second.Session)
	}
	if len(h.granted) != 1 {
		t.Fatalf("expected one granted record, got %d", len(h.granted))
	}
	if !second.AuthedTime.After(firstAuthedAt) {
		t.Fatalf("expected auth timestamp to be refreshed, first %v second %v", firstAuthedAt, second.AuthedTime)
	}
}

func TestLoadGrantedDedupesByIPAndPreservesFirstSession(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	firstAuthedAt := now.Add(-2 * time.Hour)
	secondAuthedAt := now.Add(-1 * time.Hour)
	otherAuthedAt := now

	persisted := []legacyPersistedAuthed{
		{
			IP:              "203.0.113.10",
			AuthedTime:      firstAuthedAt,
			Session:         "first-session",
			LastAccess:      "first access",
			DomainsAccessed: []string{"home.harriso.co.uk"},
			Requests:        map[time.Time]int{firstAuthedAt: 2},
		},
		{
			IP:              "203.0.113.10",
			AuthedTime:      secondAuthedAt,
			Session:         "second-session",
			LastAccess:      "second access",
			DomainsAccessed: []string{"home.harriso.co.uk", "bit.harriso.co.uk"},
			Requests:        map[time.Time]int{secondAuthedAt: 3},
		},
		{
			IP:         "198.51.100.20",
			AuthedTime: otherAuthedAt,
			Session:    "other-session",
			Requests:   map[time.Time]int{otherAuthedAt: 1},
		},
	}

	data, err := json.Marshal(persisted)
	if err != nil {
		t.Fatalf("marshal persisted grants: %v", err)
	}
	persistFile := filepath.Join(t.TempDir(), "granted.json")
	if err := os.WriteFile(persistFile, data, 0600); err != nil {
		t.Fatalf("write persisted grants: %v", err)
	}

	h := newTestHandlers()
	h.persistFile = persistFile

	h.loadGranted()

	if len(h.granted) != 2 {
		t.Fatalf("expected two granted records after dedupe, got %d", len(h.granted))
	}

	deduped := findTestGrant(&h, "203.0.113.10")
	if deduped == nil {
		t.Fatal("expected deduped grant for 203.0.113.10")
	}
	if deduped.Session != "first-session" {
		t.Fatalf("expected first session to be preserved, got %q", deduped.Session)
	}
	if !deduped.AuthedTime.Equal(secondAuthedAt) {
		t.Fatalf("expected newest auth time to be retained, got %v", deduped.AuthedTime)
	}

	savedData, err := os.ReadFile(persistFile)
	if err != nil {
		t.Fatalf("read cleaned persist file: %v", err)
	}
	var saved []persistedAuthed
	if err := json.Unmarshal(savedData, &saved); err != nil {
		t.Fatalf("unmarshal cleaned persist file: %v", err)
	}
	if len(saved) != 2 {
		t.Fatalf("expected cleaned persist file to have two records, got %d", len(saved))
	}
	var rawSaved []map[string]interface{}
	if err := json.Unmarshal(savedData, &rawSaved); err != nil {
		t.Fatalf("unmarshal raw cleaned persist file: %v", err)
	}
	for _, record := range rawSaved {
		for _, removedField := range []string{"last_access", "domains_accessed", "requests"} {
			if _, ok := record[removedField]; ok {
				t.Fatalf("expected saved record to omit %q, got %#v", removedField, record)
			}
		}
	}
}

func TestAccessPagePrefersClientIPHeader(t *testing.T) {
	h := newTestHandlers()
	h.granted["203.0.113.50"] = &authed{
		IP:         "203.0.113.50",
		AuthedTime: time.Now(),
		Session:    "session-token",
	}

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/access", nil)
	req.RemoteAddr = "10.0.0.2:12345" // fronting Caddy hop (trusted proxy)
	req.Header.Set("X-Gateway-Client-IP", "203.0.113.50")

	h.AccessPage(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 when the client-IP header matches a grant, got %d", w.Code)
	}
}

func TestAccessPageClientIPHeaderOverridesProxyAddr(t *testing.T) {
	// Regression guard for the core bug: a stranger sharing the granted
	// proxy/PoP address must NOT be authorized off that shared address.
	h := newTestHandlers()
	h.granted["10.0.0.2"] = &authed{
		IP:         "10.0.0.2",
		AuthedTime: time.Now(),
		Session:    "session-token",
	}

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/access", nil)
	req.RemoteAddr = "10.0.0.2:12345"                     // granted, but shared
	req.Header.Set("X-Gateway-Client-IP", "203.0.113.99") // real visitor, not granted

	h.AccessPage(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when the real client IP is not granted, got %d", w.Code)
	}
}

func TestClientIPTrustedProxyFallback(t *testing.T) {
	h := newTestHandlers()
	if err := h.SetTrustedProxies([]string{"10.0.0.0/8", "100.64.0.0/10"}); err != nil {
		t.Fatalf("SetTrustedProxies: %v", err)
	}

	// Untrusted peer cannot spoof X-Forwarded-For or X-Real-IP.
	req := httptest.NewRequest(http.MethodGet, "/access", nil)
	req.RemoteAddr = "198.51.100.5:4444"
	req.Header.Set("X-Forwarded-For", "203.0.113.1")
	req.Header.Set("X-Real-IP", "203.0.113.2")
	if got := h.ClientIP(req); got != "198.51.100.5" {
		t.Fatalf("untrusted peer: expected 198.51.100.5, got %q", got)
	}

	// Trusted peer walks X-Forwarded-For right-to-left skipping trusted hops.
	req = httptest.NewRequest(http.MethodGet, "/access", nil)
	req.RemoteAddr = "10.0.0.2:4444"
	req.Header.Set("X-Forwarded-For", "198.51.100.9, 203.0.113.42, 100.64.0.5")
	if got := h.ClientIP(req); got != "203.0.113.42" {
		t.Fatalf("trusted peer XFF: expected 203.0.113.42, got %q", got)
	}

	// CLIENT_IP_HEADER still takes precedence over X-Forwarded-For.
	req.Header.Set("X-Gateway-Client-IP", "203.0.113.77")
	if got := h.ClientIP(req); got != "203.0.113.77" {
		t.Fatalf("explicit header: expected 203.0.113.77, got %q", got)
	}

	// Trusted peer with X-Real-IP only.
	req = httptest.NewRequest(http.MethodGet, "/access", nil)
	req.RemoteAddr = "10.0.0.2:4444"
	req.Header.Set("X-Real-IP", "203.0.113.88")
	if got := h.ClientIP(req); got != "203.0.113.88" {
		t.Fatalf("trusted peer X-Real-IP: expected 203.0.113.88, got %q", got)
	}
}

func findTestGrant(h *Handlers, ip string) *authed {
	for _, grant := range h.granted {
		if grant.IP == ip {
			return grant
		}
	}
	return nil
}

func TestCheckLocalIPRequiresOptInAndParsesIPv4(t *testing.T) {
	h := newTestHandlers()
	h.persistFile = filepath.Join(t.TempDir(), "granted.json")

	ok, _ := h.checkLocalIP("192.168.1.10")
	if ok {
		t.Fatal("expected bypass off by default")
	}

	t.Setenv("ALLOW_LOCAL_BYPASS", "true")

	ok, record := h.checkLocalIP("192.168.1.10")
	if !ok || record == nil {
		t.Fatal("expected 192.168.1.10 to bypass when enabled")
	}

	ok, _ = h.checkLocalIP("192.168.30.1")
	if ok {
		t.Fatal("192.168.30.x is outside the documented LAN range")
	}
	ok, _ = h.checkLocalIP("10.0.0.1")
	if ok {
		t.Fatal("10/8 must not bypass")
	}
	ok, _ = h.checkLocalIP("not-an-ip")
	if ok {
		t.Fatal("garbage must not bypass")
	}
	ok, _ = h.checkLocalIP("192.168.1.1.1")
	if ok {
		t.Fatal("extra octets must not bypass")
	}
	ok, _ = h.checkLocalIP("192.168.029.1")
	if ok {
		t.Fatal("leading-zero IPv4 must not bypass")
	}

	time.Sleep(20 * time.Millisecond)
}

func TestPasswordFromEnv(t *testing.T) {
	if _, err := passwordFromEnv(""); err == nil {
		t.Fatal("expected error for empty password")
	}
	if _, err := passwordFromEnv("   "); err == nil {
		t.Fatal("expected error for whitespace password")
	}
	got, err := passwordFromEnv("  high-entropy-secret  ")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != "high-entropy-secret" {
		t.Fatalf("got %q", got)
	}
}

func TestSlackWebhookFromEnv(t *testing.T) {
	if got := slackWebhookFromEnv(""); got != "" {
		t.Fatalf("empty should stay empty, got %q", got)
	}
	if got := slackWebhookFromEnv("http://hooks.example/slack"); got != "" {
		t.Fatalf("http webhook should be rejected, got %q", got)
	}
	if got := slackWebhookFromEnv("not a url"); got != "" {
		t.Fatalf("garbage should be rejected, got %q", got)
	}
	want := "https://hooks.slack.com/services/T000/B000/xxx"
	if got := slackWebhookFromEnv(want); got != want {
		t.Fatalf("https webhook should be kept, got %q", got)
	}
}

func TestPasswordMatchesIsLengthIndependent(t *testing.T) {
	if passwordMatches("secret", "secret") != true {
		t.Fatal("expected match")
	}
	if passwordMatches("secret", "secrets") {
		t.Fatal("different lengths must not match")
	}
	if passwordMatches("", "x") {
		t.Fatal("empty vs non-empty must not match")
	}
}

func newTestHandlers() Handlers {
	// Handlers see the fronting proxy hop (a private address) as the peer, as
	// in production; the client-IP header is only honoured from that hop.
	var trusted []netip.Prefix
	for _, entry := range []string{"10.0.0.0/8", "127.0.0.1/8", "::1/128"} {
		prefix, err := parseProxyPrefix(entry)
		if err != nil {
			panic(err)
		}
		trusted = append(trusted, prefix)
	}
	return Handlers{
		Templates:        template.Must(template.New("unlock").Parse("unlock")),
		expirationDays:   30,
		cookieName:       "gateway_session",
		clientIPHeader:   "X-Gateway-Client-IP",
		granted:          make(map[string]*authed),
		loginAttempts:    make(map[string]*loginAttempt),
		maxLoginFailures: 3,
		lockoutDuration:  time.Minute,
		trustedProxies:   trusted,
	}
}

func TestAccessPageRejectsClientIPHeaderFromUntrustedPeer(t *testing.T) {
	h := newTestHandlers()
	h.granted["203.0.113.50"] = &authed{
		IP:         "203.0.113.50",
		AuthedTime: time.Now(),
		Session:    "session-token",
	}

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/access", nil)
	req.RemoteAddr = "198.51.100.5:4444" // not a trusted proxy hop
	req.Header.Set("X-Gateway-Client-IP", "203.0.113.50")

	h.AccessPage(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for a header-bearing request from an untrusted peer, got %d", w.Code)
	}
	if setCookie := w.Header().Get("Set-Cookie"); setCookie != "" {
		t.Fatalf("expected no cookie for a rejected request, got %q", setCookie)
	}
}

func TestClientIPIgnoresHeaderFromUntrustedPeer(t *testing.T) {
	h := newTestHandlers()

	req := httptest.NewRequest(http.MethodGet, "/access", nil)
	req.RemoteAddr = "198.51.100.5:4444"
	req.Header.Set("X-Gateway-Client-IP", "203.0.113.50")

	if got := h.ClientIP(req); got != "198.51.100.5" {
		t.Fatalf("expected the peer address for an untrusted header sender, got %q", got)
	}

	// The same header from the trusted front hop is honoured.
	req.RemoteAddr = "10.0.0.2:4444"
	if got := h.ClientIP(req); got != "203.0.113.50" {
		t.Fatalf("expected the header IP from a trusted proxy, got %q", got)
	}
}
