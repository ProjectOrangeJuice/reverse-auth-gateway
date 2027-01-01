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
	// Only the fronting proxy may assert the visitor IP; a request bearing the
	// client-IP header from anything else is refused before any decision is
	// made (see rejectUntrustedClientIPHeader).
	if h.rejectUntrustedClientIPHeader(w, r) {
		return
	}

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

// SetTrustedProxies configures the proxy IPs/CIDRs trusted for
// X-Forwarded-For and X-Real-IP fallback when CLIENT_IP_HEADER is absent —
// and, critically, the only peers whose CLIENT_IP_HEADER value is honoured.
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

// peerAddr returns the connecting peer's address from r.RemoteAddr.
func peerAddr(r *http.Request) (netip.Addr, bool) {
	if r == nil {
		return netip.Addr{}, false
	}
	host := strings.TrimSpace(r.RemoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	return addr, true
}

// rejectUntrustedClientIPHeader refuses a request that carries the client-IP
// header from a peer that is not in TRUSTED_PROXIES. Only the fronting proxy
// may assert the visitor IP: anyone else sending the header is spoofing (or a
// misconfigured proxy), and keying the request on the peer address instead
// would collapse every visitor onto one grant. Failing closed keeps a
// misconfigured or internet-exposed gateway from silently granting shared
// access. It writes the response and reports true when the request was
// rejected.
func (h *Handlers) rejectUntrustedClientIPHeader(w http.ResponseWriter, r *http.Request) bool {
	if h.clientIPHeader == "" {
		return false
	}
	if strings.TrimSpace(r.Header.Get(h.clientIPHeader)) == "" {
		return false
	}
	if peer, ok := peerAddr(r); ok && h.isTrustedProxy(peer) {
		return false
	}
	log.Printf("Rejecting request from %v: %s header sent by a peer that is not a trusted proxy", r.RemoteAddr, h.clientIPHeader)
	http.Error(w, "Forbidden", http.StatusForbidden)
	return true
}

// ClientIP returns the real per-visitor IP. Behind Cloudflare + Railway, the
// connecting peer is the fronting Caddy on the private Railway network, which
// injects the resolved client IP via clientIPHeader (default
// X-Gateway-Client-IP). That header is only honoured when the peer is a
// trusted proxy (TRUSTED_PROXIES; default private/CGNAT/Tailscale/loopback
// ranges): any other peer could spoof it, so its header is ignored and the
// request falls back to the peer's own address. The auth handlers reject
// header-bearing requests from untrusted peers outright (403), see
// rejectUntrustedClientIPHeader. Falls back to trusted-proxy
// X-Forwarded-For / X-Real-IP / RemoteAddr for local/dev, or if the header is
// missing or malformed.
func (h *Handlers) ClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	if h.clientIPHeader != "" {
		if v := strings.TrimSpace(r.Header.Get(h.clientIPHeader)); v != "" {
			if net.ParseIP(v) != nil {
				if peer, ok := peerAddr(r); ok && h.isTrustedProxy(peer) {
					return v
				}
				log.Printf("Ignoring %s header %q from %v: peer is not a trusted proxy", h.clientIPHeader, v, r.RemoteAddr)
			} else {
				log.Printf("Ignoring invalid %s header %q from %v", h.clientIPHeader, v, r.RemoteAddr)
			}
		}
	}
	return h.fallbackClientIP(r)
}

func (h *Handlers) fallbackClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	peerAddr, ok := peerAddr(r)
	if !ok {
		host := strings.TrimSpace(r.RemoteAddr)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		return host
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
