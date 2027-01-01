package web

import (
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// slackRecorder is a fake Slack endpoint: it records each POST body and never
// touches the network.
type slackRecorder struct {
	mu       sync.Mutex
	payloads []string
	block    chan struct{} // when non-nil, every request blocks until closed
}

func (s *slackRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(req.Body)
	s.mu.Lock()
	s.payloads = append(s.payloads, string(body))
	block := s.block
	s.mu.Unlock()
	if block != nil {
		<-block
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader("ok")),
		Header:     make(http.Header),
	}, nil
}

func (s *slackRecorder) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.payloads)
}

func (s *slackRecorder) snapshot() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.payloads...)
}

func withSlackRecorder(h *Handlers) *slackRecorder {
	rec := &slackRecorder{}
	h.slackWebhook = "https://hooks.slack.com/services/T000/B000/xxx"
	h.httpClient = &http.Client{Transport: rec, Timeout: 2 * time.Second}
	return rec
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestNotifyCoalescesBurstOfFailedUnlocks(t *testing.T) {
	h := newTestHandlers()
	h.unlockPasswd = testPassword
	h.persistFile = filepath.Join(t.TempDir(), "granted.json")
	h.maxLoginFailures = 100 // stay below the lockout threshold
	rec := withSlackRecorder(&h)

	const ip = "203.0.113.7"
	for i := 0; i < 5; i++ {
		if status, _ := postUnlock(&h, ip, "wrong"); status != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, status)
		}
	}

	waitFor(t, "first Slack notification", func() bool { return rec.count() >= 1 })
	// Give the worker a moment to deliver anything else that was queued.
	time.Sleep(50 * time.Millisecond)

	payloads := rec.snapshot()
	if len(payloads) != 1 {
		t.Fatalf("expected one coalesced Slack POST for the burst, got %d: %v", len(payloads), payloads)
	}
	if !strings.Contains(payloads[0], ip+" incorrect password") {
		t.Fatalf("unexpected Slack payload: %s", payloads[0])
	}
}

func TestNotifySuppressedCountReportedAfterCoalesceWindow(t *testing.T) {
	h := newTestHandlers()
	h.unlockPasswd = testPassword
	h.persistFile = filepath.Join(t.TempDir(), "granted.json")
	h.maxLoginFailures = 100
	h.notifyCoalesceWindow = 40 * time.Millisecond
	rec := withSlackRecorder(&h)

	const ip = "203.0.113.9"
	if status, _ := postUnlock(&h, ip, "wrong"); status != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", status)
	}
	waitFor(t, "first notification", func() bool { return rec.count() >= 1 })

	// Two more failures inside the window are suppressed...
	for i := 0; i < 2; i++ {
		postUnlock(&h, ip, "wrong")
	}
	time.Sleep(20 * time.Millisecond)
	if got := rec.count(); got != 1 {
		t.Fatalf("expected notifications inside the coalesce window to be suppressed, got %d POSTs", got)
	}

	// ...and reported as suppressed on the next message once the window passed.
	time.Sleep(60 * time.Millisecond)
	if status, _ := postUnlock(&h, ip, "wrong"); status != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", status)
	}
	waitFor(t, "post-window notification", func() bool { return rec.count() >= 2 })
	payloads := rec.snapshot()
	if !strings.Contains(payloads[1], "suppressed") {
		t.Fatalf("expected the suppressed count in the follow-up payload, got %q", payloads[1])
	}
}

func TestNotifyQueueFullReturnsWithoutBlocking(t *testing.T) {
	h := newTestHandlers()
	rec := withSlackRecorder(&h)
	block := make(chan struct{})
	rec.block = block
	h.startNotifier()

	// The first event keeps the single worker busy inside the Slack POST.
	h.notify("203.0.113.1", false)
	waitFor(t, "worker to enter the Slack POST", func() bool { return rec.count() >= 1 })

	done := make(chan struct{})
	go func() {
		for i := 0; i < notifyQueueSize*4; i++ {
			h.notify("203.0.113."+strconv.Itoa(i+2), false)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		close(block)
		t.Fatal("notify blocked while the queue was full")
	}

	if got := len(h.notifyCh); got > notifyQueueSize {
		close(block)
		t.Fatalf("queue grew past its cap: %d > %d", got, notifyQueueSize)
	}
	close(block)
}

func TestNotifySkipsLockedOutIP(t *testing.T) {
	h := newTestHandlers() // maxLoginFailures = 3
	h.unlockPasswd = testPassword
	h.persistFile = filepath.Join(t.TempDir(), "granted.json")
	h.notifyCoalesceWindow = 10 * time.Millisecond
	rec := withSlackRecorder(&h)

	const ip = "203.0.113.11"
	for i := 0; i < 3; i++ {
		postUnlock(&h, ip, "wrong")
	}
	waitFor(t, "lockout notification", func() bool { return rec.count() >= 1 })
	time.Sleep(30 * time.Millisecond) // well past the coalesce window

	before := rec.count()
	// Locked out: every attempt is refused with 429 before a notification is
	// ever queued, so no further Slack POST may appear.
	for i := 0; i < 3; i++ {
		if status, _ := postUnlock(&h, ip, testPassword); status != http.StatusTooManyRequests {
			t.Fatalf("expected 429 while locked out, got %d", status)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if got := rec.count(); got != before {
		t.Fatalf("expected no Slack POST once locked out: before=%d after=%d", before, got)
	}
}
