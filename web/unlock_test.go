package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testPassword = "test-password"

// postUnlock issues a POST /unlock from ip with the given password. The real
// client IP is supplied via X-Gateway-Client-IP, the way the fronting Caddy
// passes it.
func postUnlock(h *Handlers, ip, pass string) (int, *httptest.ResponseRecorder) {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/unlock", strings.NewReader("pass="+pass))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "10.0.0.2:12345" // fronting Caddy hop (trusted proxy)
	req.Header.Set("X-Gateway-Client-IP", ip)
	h.UnlockPage(w, req)
	return w.Code, w
}

func TestUnlockWrongPasswordReturns401(t *testing.T) {
	h := newTestHandlers()
	h.unlockPasswd = testPassword
	h.persistFile = filepath.Join(t.TempDir(), "granted.json")

	status, w := postUnlock(&h, "203.0.113.7", "wrong")

	if status != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong password, got %d", status)
	}
	if !strings.Contains(w.Body.String(), "unlock") {
		t.Fatalf("expected unlock page to still render on 401, got %q", w.Body.String())
	}
}

func TestUnlockCorrectPasswordGrantsHeaderIP(t *testing.T) {
	h := newTestHandlers()
	h.unlockPasswd = testPassword
	h.persistFile = filepath.Join(t.TempDir(), "granted.json")

	status, w := postUnlock(&h, "203.0.113.7", testPassword)

	if status != http.StatusOK {
		t.Fatalf("expected 200 on correct password, got %d", status)
	}
	if findTestGrant(&h, "203.0.113.7") == nil {
		t.Fatal("expected the header IP (real visitor) to be granted")
	}
	if !strings.Contains(w.Header().Get("Set-Cookie"), "gateway_session=") {
		t.Fatalf("expected a session cookie to be set, got %q", w.Header().Get("Set-Cookie"))
	}

	// The production path fires saveGranted in a goroutine. Give it a
	// moment so the temp file write/rename completes before t.TempDir
	// cleanup runs. Without this the RemoveAll can fail with "directory
	// not empty" under load or slow CI filesystems (pre-existing timing
	// sensitivity around async persist).
	time.Sleep(20 * time.Millisecond)
}

func TestUnlockLocksOutAfterRepeatedFailures(t *testing.T) {
	h := newTestHandlers() // maxLoginFailures = 3
	h.unlockPasswd = testPassword
	h.persistFile = filepath.Join(t.TempDir(), "granted.json")

	const ip = "203.0.113.7"
	for i := 0; i < 3; i++ {
		if status, _ := postUnlock(&h, ip, "wrong"); status != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, status)
		}
	}

	// Now locked out: even the correct password is refused with 429.
	status, w := postUnlock(&h, ip, testPassword)
	if status != http.StatusTooManyRequests {
		t.Fatalf("expected 429 once locked out, got %d", status)
	}
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("expected a Retry-After header on lockout")
	}
	if findTestGrant(&h, ip) != nil {
		t.Fatal("locked-out IP must not be granted even with the correct password")
	}

	// A different IP is unaffected by the lockout.
	if status, _ := postUnlock(&h, "203.0.113.8", testPassword); status != http.StatusOK {
		t.Fatalf("expected a different IP to still unlock (200), got %d", status)
	}

	// Allow async saveGranted goroutine(s) to finish before TempDir cleanup.
	time.Sleep(20 * time.Millisecond)
}

func TestUnlockSuccessClearsFailureCount(t *testing.T) {
	h := newTestHandlers() // maxLoginFailures = 3
	h.unlockPasswd = testPassword
	h.persistFile = filepath.Join(t.TempDir(), "granted.json")

	const ip = "203.0.113.7"
	// Two failures (below threshold), a success that resets the counter, then
	// two more failures -- still below threshold, so no lockout.
	for _, pass := range []string{"wrong", "wrong", testPassword, "wrong", "wrong"} {
		_, _ = postUnlock(&h, ip, pass)
	}

	if locked, _ := h.isLockedOut(ip); locked {
		t.Fatal("expected a successful unlock to reset the failure count")
	}

	// Allow async saveGranted goroutine(s) to finish before TempDir cleanup.
	time.Sleep(20 * time.Millisecond)
}

func TestUnlockOversizedBodyReturns413(t *testing.T) {
	h := newTestHandlers()
	h.unlockPasswd = testPassword
	h.persistFile = filepath.Join(t.TempDir(), "granted.json")

	body := "pass=" + strings.Repeat("a", unlockBodyLimit+1024)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/unlock", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "10.0.0.2:12345" // fronting Caddy hop (trusted proxy)
	req.Header.Set("X-Gateway-Client-IP", "203.0.113.7")
	h.UnlockPage(w, req)

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", w.Code)
	}
}

func TestUnlockRejectsClientIPHeaderFromUntrustedPeer(t *testing.T) {
	h := newTestHandlers()
	h.unlockPasswd = testPassword
	h.persistFile = filepath.Join(t.TempDir(), "granted.json")

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/unlock", strings.NewReader("pass="+testPassword))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "198.51.100.5:4444" // direct, untrusted peer
	req.Header.Set("X-Gateway-Client-IP", "203.0.113.7")
	h.UnlockPage(w, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for a header-bearing request from an untrusted peer, got %d", w.Code)
	}
	if findTestGrant(&h, "203.0.113.7") != nil {
		t.Fatal("an untrusted header-bearing request must not create a grant")
	}
}

func TestRegisterFailedLoginFailsClosedWhenTableFull(t *testing.T) {
	h := newTestHandlers()
	for i := 0; i < maxLoginAttemptKeys; i++ {
		ip := fmt.Sprintf("198.51.%d.%d", i/256, i%256)
		if !h.registerFailedLogin(ip) {
			t.Fatalf("entry %d: expected a new IP below the cap to be tracked", i)
		}
	}
	if ok := h.registerFailedLogin("203.0.113.250"); ok {
		t.Fatal("expected a new IP to fail closed once the table is full")
	}
	if ok := h.registerFailedLogin("198.51.0.0"); !ok {
		t.Fatal("expected an already-tracked IP to keep being tracked")
	}
	if got := len(h.loginAttempts); got != maxLoginAttemptKeys {
		t.Fatalf("expected the table to stay at %d entries, got %d", maxLoginAttemptKeys, got)
	}
}

func TestUnlockFailsClosedWhenLockoutTableFull(t *testing.T) {
	h := newTestHandlers()
	h.unlockPasswd = testPassword
	h.persistFile = filepath.Join(t.TempDir(), "granted.json")
	h.loginAttempts = make(map[string]*loginAttempt, maxLoginAttemptKeys)
	now := time.Now()
	for i := 0; i < maxLoginAttemptKeys; i++ {
		h.loginAttempts[fmt.Sprintf("198.51.%d.%d", i/256, i%256)] = &loginAttempt{lastSeen: now}
	}

	status, w := postUnlock(&h, "203.0.113.200", "wrong")
	if status != http.StatusTooManyRequests {
		t.Fatalf("expected 429 when the lockout table is full, got %d", status)
	}
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After on the fail-closed response")
	}
	if findTestGrant(&h, "203.0.113.200") != nil {
		t.Fatal("no grant must be created for a refused unlock attempt")
	}
}
