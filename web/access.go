package web

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
)

func (h *Handlers) AccessPage(w http.ResponseWriter, r *http.Request) {
	connectorIP := h.ClientIP(r)

	if cookie, err := r.Cookie(h.cookieName); err == nil {
		if authRecord := h.findGrantedBySession(cookie.Value); authRecord != nil {
			if h.isExpired(authRecord) {
				log.Printf("Session for IP %s has expired (authed %v)", authRecord.IP, authRecord.AuthedTime)
				h.clearSessionCookie(w)
			} else {
				w.WriteHeader(http.StatusOK)
				return
			}
		}
	}

	h.grantedLock.Lock()
	authRecord := h.granted[connectorIP]
	h.grantedLock.Unlock()

	if authRecord != nil {
		// Check if IP has expired
		if h.isExpired(authRecord) {
			log.Printf("IP %s has expired (authed %v)", connectorIP, authRecord.AuthedTime)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		h.setSessionCookie(w, authRecord)
		w.WriteHeader(http.StatusOK)
		return
	}

	local, record := h.checkLocalIP(connectorIP)
	if local {
		h.setSessionCookie(w, record)
		w.WriteHeader(http.StatusOK)
		return
	}

	log.Printf("Rejecting access for %s (trying to access %s)", connectorIP, r.Host)
	w.WriteHeader(http.StatusUnauthorized)
}

func (h *Handlers) checkLocalIP(ip string) (bool, *authed) {
	// Only allow local IP bypass if explicitly enabled via environment variable
	if os.Getenv("ALLOW_LOCAL_BYPASS") != "true" {
		return false, nil
	}

	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false, nil
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	if !addr.Is4() {
		return false, nil
	}

	octets := addr.As4()
	// 192.168.0.0–192.168.29.255 — the on-prem LAN ranges this homelab uses.
	if octets[0] == 192 && octets[1] == 168 && octets[2] < 30 {
		log.Printf("Local IP bypass enabled: adding %s to allowed list", ip)
		record, err := h.addGranted(addr.String())
		if err != nil {
			log.Printf("could not create local bypass auth for %s: %v", ip, err)
			return false, nil
		}
		return true, record
	}
	return false, nil
}

func (h *Handlers) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     h.cookieName,
		Value:    "",
		MaxAge:   -1,
		Path:     "/",
		Domain:   h.cookieDomain,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func (h *Handlers) setSessionCookie(w http.ResponseWriter, authRecord *authed) {
	session := snapshotPersisted(authRecord).Session
	http.SetCookie(w, &http.Cookie{
		Name:     h.cookieName,
		Value:    session,
		MaxAge:   h.cookieMaxAgeSeconds(),
		Path:     "/",
		Domain:   h.cookieDomain,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// SetTrustedProxies configures the proxy IPs/CIDRs trusted for X-Forwarded-For
// and X-Real-IP fallback when CLIENT_IP_HEADER is absent.
func (h *Handlers) SetTrustedProxies(raw []string) error {
	prefixes := make([]netip.Prefix, 0, len(raw))
	for _, entry := range raw {
		p, err := parseProxyPrefix(entry)
		if err != nil {
			return fmt.Errorf("invalid proxy %q: %w", entry, err)
		}
		prefixes = append(prefixes, p)
	}
	h.trustedProxies = prefixes
	return nil
}

func parseProxyPrefix(entry string) (netip.Prefix, error) {
	if prefix, err := netip.ParsePrefix(entry); err == nil {
		return prefix, nil
	}
	addr, err := netip.ParseAddr(entry)
	if err != nil {
		return netip.Prefix{}, err
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

func (h *Handlers) isTrustedProxy(addr netip.Addr) bool {
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	for _, p := range h.trustedProxies {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// RealClientIP returns the per-visitor client IP from the given header name
// when the header is present and contains a syntactically valid IP address.
// Returns "" otherwise so the caller can fall back to peer / forwarded headers.
func RealClientIP(r *http.Request, headerName string) string {
	if r == nil || headerName == "" {
		return ""
	}
	if v := strings.TrimSpace(r.Header.Get(headerName)); v != "" {
		if net.ParseIP(v) != nil {
			return v
		}
	}
	return ""
}

// ClientIP returns the real per-visitor IP. Behind Cloudflare + Railway, the
// connecting peer is a private Railway hop, so the fronting Caddy injects the
// resolved client IP via clientIPHeader (default X-Gateway-Client-IP). We trust
// that header because the gateway is only reachable from Caddy over the internal
// network. Falls back to trusted-proxy X-Forwarded-For / X-Real-IP / RemoteAddr
// for local/dev, or if the header is missing or malformed.
func (h *Handlers) ClientIP(r *http.Request) string {
	if ip := RealClientIP(r, h.clientIPHeader); ip != "" {
		return ip
	}
	fallback := h.fallbackClientIP(r)
	if h.clientIPHeader != "" {
		if v := strings.TrimSpace(r.Header.Get(h.clientIPHeader)); v != "" {
			log.Printf("Ignoring invalid %s header %q from %v", h.clientIPHeader, v, fallback)
		}
	}
	return fallback
}

func (h *Handlers) fallbackClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	host := strings.TrimSpace(r.RemoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	peerAddr, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	if peerAddr.Is4In6() {
		peerAddr = peerAddr.Unmap()
	}
	if !h.isTrustedProxy(peerAddr) {
		return peerAddr.String()
	}

	var xff []netip.Addr
	for _, header := range r.Header.Values("X-Forwarded-For") {
		for _, part := range strings.Split(header, ",") {
			if addr, err := netip.ParseAddr(strings.TrimSpace(part)); err == nil {
				if addr.Is4In6() {
					addr = addr.Unmap()
				}
				xff = append(xff, addr)
			}
		}
	}
	if len(xff) > 0 {
		for i := len(xff) - 1; i >= 0; i-- {
			if !h.isTrustedProxy(xff[i]) {
				return xff[i].String()
			}
		}
		return xff[0].String()
	}

	if realIP := RealClientIP(r, "X-Real-IP"); realIP != "" {
		return realIP
	}
	return peerAddr.String()
}
