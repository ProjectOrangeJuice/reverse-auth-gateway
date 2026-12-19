package web

import (
	"bytes"
	"errors"
	"log"
	"net/http"
	"strconv"
	"time"
)

func (h *Handlers) UnlockPage(w http.ResponseWriter, r *http.Request) {
	status := http.StatusOK

	if r.Method == http.MethodPost {
		ip := h.ClientIP(r)

		if locked, retryIn := h.isLockedOut(ip); locked {
			log.Printf("Rejecting login from locked-out IP %v (%ds remaining)", ip, int(retryIn.Seconds()))
			w.Header().Set("Retry-After", strconv.Itoa(int(retryIn.Seconds())+1))
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, unlockBodyLimit)
		if err := r.ParseForm(); err != nil {
			log.Printf("Rejecting malformed unlock POST from %v: %v", ip, err)
			var maxBytesError *http.MaxBytesError
			if errors.As(err, &maxBytesError) {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		password, valid := validatePassword(r.FormValue("pass"))
		if !valid {
			log.Printf("Invalid password format from %v", ip)
			w.WriteHeader(http.StatusBadRequest)
			return
		}

		if passwordMatches(password, h.unlockPasswd) {
			record, err := h.addGranted(ip)
			if err != nil {
				log.Printf("Failed to create auth session for %v: %v", ip, err)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			h.clearLoginAttempts(ip)
			h.setSessionCookie(w, record)
		} else {
			h.registerFailedLogin(ip)
			log.Printf("Failed login from %v", ip)
			go h.notify(ip, false)
			// Return 401 (not 200) so a failed unlock is distinguishable in
			// access logs; the page still renders below for the user.
			status = http.StatusUnauthorized
		}
	}

	var buf bytes.Buffer
	if err := h.Templates.ExecuteTemplate(&buf, "unlock", nil); err != nil {
		log.Printf("Failed to render unlock page: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = buf.WriteTo(w)
}

func (h *Handlers) addGranted(ip string) (*authed, error) {
	now := time.Now()

	h.grantedLock.Lock()
	if existing := h.reuseGrantedIPLocked(ip, now); existing != nil {
		h.grantedLock.Unlock()
		log.Printf("Reusing existing auth session for %v", ip)
		go h.saveGranted()
		return existing, nil
	}

	record, err := newAuthed(ip, now)
	if err != nil {
		h.grantedLock.Unlock()
		return nil, err
	}
	h.granted[ip] = record
	h.grantedLock.Unlock()

	log.Printf("Adding %v to allowed list", ip)

	go h.saveGranted()
	go h.notify(ip, true)

	return record, nil
}
