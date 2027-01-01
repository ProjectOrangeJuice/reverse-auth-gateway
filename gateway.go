package main

import (
	"context"
	"flag"
	"fmt"
	"gateway/web"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// defaultTrustedProxies is the set of hops directly in front of the gateway.
// The real client IP no longer comes from walking X-Forwarded-For across
// Cloudflare; the fronting Caddy resolves it (from CF-Connecting-IP) and passes
// it explicitly via CLIENT_IP_HEADER. So we only trust the immediate private /
// Tailscale hop here. The Cloudflare ranges were removed deliberately: trusting
// them let a shared PoP egress IP masquerade as the client.
//
// The same set gates the CLIENT_IP_HEADER itself: the gateway binds :PORT on
// all interfaces (the Railway private network reaches it as
// reverse-auth-gateway.railway.internal:8080), so the connecting peer is the
// only thing that distinguishes the fronting Caddy from anyone else who can
// reach the port. A request carrying the header from a peer outside this set
// is rejected with 403 (fail closed) and the header is never used as an IP.
var defaultTrustedProxies = []string{
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"100.64.0.0/10",
	"127.0.0.1/8",
	"::1/128",
	"fc00::/7",
	"fe80::/10",
}

// healthcheckFlag makes the binary probe its own /health endpoint and exit
// non-zero when unhealthy. The runtime image is FROM scratch (no shell, no
// curl), so the container HEALTHCHECK re-executes the binary with this flag.
var healthcheckFlag = flag.Bool("healthcheck", false, "probe the local /health endpoint and exit 0 when healthy")

func main() {
	flag.Parse()
	if *healthcheckFlag {
		os.Exit(probeOwnHealth())
	}

	handlers := web.SetupHandlers()

	trustedProxies := getTrustedProxies()
	if len(trustedProxies) > 0 {
		if err := handlers.SetTrustedProxies(trustedProxies); err != nil {
			log.Fatalf("invalid TRUSTED_PROXIES configuration: %v", err)
		}
	}

	// Coarse throttle on the auth endpoints. The real brute-force defense is the
	// per-IP lockout in the web package (keyed on the resolved client IP); this
	// just smooths bursts.
	authLim := newIPRateLimiter(2, 5, time.Hour)

	// Higher limit for access checks (nginx/Caddy calls this per request)
	accessLim := newIPRateLimiter(50, 50, time.Hour)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", healthHandler)
	mux.Handle("POST /unlock", limitByClientIP(authLim, handlers.ClientIP, http.HandlerFunc(handlers.UnlockPage)))
	mux.Handle("GET /unlock", limitByClientIP(authLim, handlers.ClientIP, http.HandlerFunc(handlers.UnlockPage)))
	mux.Handle("GET /access", limitByClientIP(accessLim, handlers.ClientIP, http.HandlerFunc(handlers.AccessPage)))
	mux.Handle("GET /css/", staticCSSHandler("web/src/css"))

	addr, err := listenAddr()
	if err != nil {
		log.Fatal(err)
	}

	server := &http.Server{
		Addr:              addr,
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		Handler:           recoverMiddleware(securityHeaders(mux)),
	}

	go func() {
		log.Printf("listening on %s", server.Addr)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("listen: %v", err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		log.Fatalf("server shutdown: %v", err)
	}
}

// probeOwnHealth implements -healthcheck: it GETs the local /health endpoint
// and returns a process exit code (0 healthy, 1 otherwise).
func probeOwnHealth() int {
	addr, err := listenAddr()
	if err != nil {
		fmt.Fprintf(os.Stderr, "healthcheck: %v\n", err)
		return 1
	}
	if err := probeHealth("http://127.0.0.1"+addr+"/health", 2*time.Second); err != nil {
		fmt.Fprintf(os.Stderr, "healthcheck: %v\n", err)
		return 1
	}
	return 0
}

func probeHealth(url string, timeout time.Duration) error {
	client := &http.Client{Timeout: timeout}
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d from %s", resp.StatusCode, url)
	}
	return nil
}

func recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("panic recovered: %v", rec)
				w.WriteHeader(http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'")
		next.ServeHTTP(w, r)
	})
}

func healthHandler(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
}

func staticCSSHandler(dir string) http.Handler {
	fs := http.StripPrefix("/css/", http.FileServer(http.Dir(dir)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rel := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/css/")
		if rel == "" || rel == "/css" || strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r)
			return
		}
		info, err := os.Stat(filepath.Join(dir, filepath.FromSlash(rel)))
		if err != nil || info.IsDir() {
			http.NotFound(w, r)
			return
		}
		fs.ServeHTTP(w, r)
	})
}

func listenAddr() (string, error) {
	port := os.Getenv("PORT")
	if port == "" {
		port = "9090"
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("invalid PORT %q (want 1-65535)", port)
	}
	return ":" + port, nil
}

func getTrustedProxies() []string {
	proxies := os.Getenv("TRUSTED_PROXIES")
	if proxies == "" {
		return append([]string(nil), defaultTrustedProxies...)
	}
	var valid []string
	for _, p := range strings.Split(proxies, ",") {
		p = strings.TrimSpace(p)
		if isTrustedProxyValue(p) {
			valid = append(valid, p)
		} else {
			log.Printf("Ignoring invalid trusted proxy value: %q", p)
		}
	}
	return valid
}

func isTrustedProxyValue(proxy string) bool {
	if net.ParseIP(proxy) != nil {
		return true
	}

	_, _, err := net.ParseCIDR(proxy)
	return err == nil
}
