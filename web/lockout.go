package web

import (
	"log"
	"time"
)

// maxLoginAttemptKeys caps the per-IP failure/lockout table. Each entry is a
// map key plus a small struct; the cap keeps the table inside the container's
// GOMEMLIMIT=15MiB. Once the table is full and stale entries have been swept,
// new IPs fail closed: their unlock attempts are refused (429) until entries
// expire instead of letting the map grow without bound.
const maxLoginAttemptKeys = 1024

// loginAttempt tracks failed unlock attempts for a single client IP so repeated
// guesses can be locked out. Behind Cloudflare the only throttle on the cloud
// path is per-IP, so this is the primary brute-force defense against a single
// shared password.
type loginAttempt struct {
	failures    int
	lockedUntil time.Time
	lastSeen    time.Time
}

// isLockedOut reports whether the IP is currently locked out and, if so, how
// long remains.
func (h *Handlers) isLockedOut(ip string) (bool, time.Duration) {
	h.loginLock.Lock()
	defer h.loginLock.Unlock()

	a := h.loginAttempts[ip]
	if a == nil {
		return false, 0
	}
	if remaining := time.Until(a.lockedUntil); remaining > 0 {
		return true, remaining
	}
	return false, 0
}

// registerFailedLogin records a failed unlock for the IP and locks it out once
// the failure threshold is reached. It reports false when the tracking table
// is full and the IP is not already tracked (fail closed): the caller must
// refuse the attempt rather than proceed untracked.
func (h *Handlers) registerFailedLogin(ip string) bool {
	h.loginLock.Lock()
	defer h.loginLock.Unlock()

	if h.loginAttempts == nil {
		h.loginAttempts = make(map[string]*loginAttempt)
	}

	now := time.Now()
	a := h.loginAttempts[ip]
	if a == nil {
		if len(h.loginAttempts) >= maxLoginAttemptKeys {
			// Sweep stale entries before deciding; only fail closed if the
			// table is still full.
			h.pruneLoginAttemptsLocked(now)
			if len(h.loginAttempts) >= maxLoginAttemptKeys {
				log.Printf("Login-attempt table full (%d entries); refusing to track new IP %s", len(h.loginAttempts), ip)
				return false
			}
		}
		a = &loginAttempt{}
		h.loginAttempts[ip] = a
	}
	a.lastSeen = now
	a.failures++

	if h.maxLoginFailures > 0 && a.failures >= h.maxLoginFailures {
		a.lockedUntil = now.Add(h.lockoutDuration)
		a.failures = 0
		log.Printf("Locking out %s until %v after repeated failed logins", ip, a.lockedUntil)
	}

	// Keep the table swept while it is under pressure so stale entries are
	// reclaimed well before the hourly cleanup tick.
	if len(h.loginAttempts) >= maxLoginAttemptKeys/2 {
		h.pruneLoginAttemptsLocked(now)
	}

	return true
}

// clearLoginAttempts drops any failure/lockout state for the IP, called after a
// successful unlock.
func (h *Handlers) clearLoginAttempts(ip string) {
	h.loginLock.Lock()
	defer h.loginLock.Unlock()

	delete(h.loginAttempts, ip)
}

// pruneLoginAttempts removes stale entries so the map can't grow unbounded from
// a churn of distinct failing IPs.
func (h *Handlers) pruneLoginAttempts(now time.Time) {
	h.loginLock.Lock()
	defer h.loginLock.Unlock()

	h.pruneLoginAttemptsLocked(now)
}

func (h *Handlers) pruneLoginAttemptsLocked(now time.Time) {
	for ip, a := range h.loginAttempts {
		if now.After(a.lockedUntil) && now.Sub(a.lastSeen) > time.Hour {
			delete(h.loginAttempts, ip)
		}
	}
}
