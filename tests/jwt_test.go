package jwt_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MicahParks/jwkset"
	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/roadrunner-server/config/v6"
	"github.com/roadrunner-server/endure/v2"
	httpPlugin "github.com/roadrunner-server/http/v6"
	"github.com/roadrunner-server/http/v6/api"
	jwt "github.com/roadrunner-server/jwt/v6"
	"github.com/roadrunner-server/logger/v6"
	ratelimiter "github.com/roadrunner-server/rate-limiter/v6"
	"github.com/roadrunner-server/server/v6"
	"github.com/stretchr/testify/require"
)

type statProvider interface {
	MetricsCollector() []prometheus.Collector
}

var (
	_ api.Middleware = (*jwt.Plugin)(nil)
	_ statProvider   = (*jwt.Plugin)(nil)
)

type workerResponse struct {
	Path       string              `json:"path"`
	Query      map[string]any      `json:"query"`
	Cookies    map[string]string   `json:"cookies"`
	Attributes map[string]any      `json:"attributes"`
	Headers    map[string][]string `json:"headers"`
}

func TestHTTPIntegrationAttributesHeadersAndStrip(t *testing.T) {
	const secret = "integration-secret-key"
	client, baseURL := startRoadRunner(t, fmt.Sprintf(`
  middleware: [jwt]
  jwt:
    algorithms: [HS256]
    secret: %q
    strip_token: true
    mode: optional
    include_paths: ["/api/**"]
    skip_paths: ["/api/health"]
    attributes:
      jwt_sub: sub
      jwt_role: realm_access.role
      jwt_big: big_id
    headers:
      X-Auth-Sub: sub
`, secret))

	exp := time.Now().Add(time.Minute).Unix()
	validTok := signHMAC(t, secret, gojwt.MapClaims{
		"sub":          "user-101",
		"exp":          exp,
		"big_id":       int64(9007199254740993),
		"realm_access": map[string]any{"role": "maintainer"},
	})

	// 1. Valid token -> PHP worker receives jwt_claims JSON, flat attributes, and verified X-Auth-Sub; Authorization is stripped.
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"/api/profile", nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+validTok)
	req.Header.Set("X-Auth-Sub", "spoofed-user")

	resp, err := client.Do(req)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	var decoded workerResponse
	require.NoError(t, json.Unmarshal(body, &decoded))
	require.Equal(t, "user-101", decoded.Attributes["jwt_sub"])
	require.Equal(t, "maintainer", decoded.Attributes["jwt_role"])
	require.Equal(t, "9007199254740993", decoded.Attributes["jwt_big"])
	require.Equal(t, []string{"user-101"}, headerValues(decoded.Headers, "X-Auth-Sub"))
	require.Empty(t, headerValues(decoded.Headers, "Authorization"))

	rawClaims, ok := decoded.Attributes["jwt_claims"].(string)
	require.True(t, ok)
	var claimsObj map[string]any
	require.NoError(t, json.Unmarshal([]byte(rawClaims), &claimsObj))
	require.Equal(t, "user-101", claimsObj["sub"])

	// 2. Spoofed X-Auth-Sub on skipped path and optional anonymous path must be stripped before reaching PHP.
	for _, tc := range []struct {
		name string
		path string
	}{
		{name: "skipped path", path: "/api/health"},
		{name: "optional anonymous path", path: "/api/profile"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reqSpoof, err := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+tc.path, nil)
			require.NoError(t, err)
			reqSpoof.Header.Set("X-Auth-Sub", "spoofed-admin")

			respSpoof, err := client.Do(reqSpoof)
			require.NoError(t, err)
			spoofBody, err := io.ReadAll(respSpoof.Body)
			_ = respSpoof.Body.Close()
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, respSpoof.StatusCode)

			var decSpoof workerResponse
			require.NoError(t, json.Unmarshal(spoofBody, &decSpoof))
			require.Empty(t, headerValues(decSpoof.Headers, "X-Auth-Sub"))
			_, hasSubAttr := decSpoof.Attributes["jwt_sub"]
			require.False(t, hasSubAttr)
		})
	}

	// 3. Invalid token returns 401 with RFC 6750 challenge before calling PHP.
	reqBad, err := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"/api/profile", nil)
	require.NoError(t, err)
	reqBad.Header.Set("Authorization", "Bearer invalid.jwt.token")
	respBad, err := client.Do(reqBad)
	require.NoError(t, err)
	_ = respBad.Body.Close()
	require.Equal(t, http.StatusUnauthorized, respBad.StatusCode)
	require.Equal(t, `Bearer error="invalid_token"`, respBad.Header.Get("WWW-Authenticate"))
	require.Equal(t, "no-store", respBad.Header.Get("Cache-Control"))
}

func TestHTTPIntegrationJWKSURIRotation(t *testing.T) {
	k1, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	k2, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	var rotated atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		store := jwkset.NewMemoryStorage()
		j1, err := jwkset.NewJWKFromKey(&k1.PublicKey, jwkset.JWKOptions{
			Metadata: jwkset.JWKMetadataOptions{KID: "k1", USE: jwkset.UseSig, ALG: jwkset.AlgRS256},
		})
		require.NoError(t, err)
		require.NoError(t, store.KeyWrite(ctx, j1))
		if rotated.Load() {
			j2, err := jwkset.NewJWKFromKey(&k2.PublicKey, jwkset.JWKOptions{
				Metadata: jwkset.JWKMetadataOptions{KID: "k2", USE: jwkset.UseSig, ALG: jwkset.AlgRS256},
			})
			require.NoError(t, err)
			require.NoError(t, store.KeyWrite(ctx, j2))
		}
		raw, err := store.JSONPublic(ctx)
		require.NoError(t, err)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	}))
	defer srv.Close()

	client, baseURL := startRoadRunner(t, fmt.Sprintf(`
  middleware: [jwt]
  jwt:
    algorithms: [RS256]
    jwks_uri: %q
    jwks_unknown_kid_rate_limit: 5m
    attributes:
      jwt_sub: sub
`, srv.URL))

	exp := time.Now().Add(time.Minute).Unix()

	// Unauthenticated request fails before PHP.
	reqMissing, err := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"/", nil)
	require.NoError(t, err)
	respMissing, err := client.Do(reqMissing)
	require.NoError(t, err)
	_ = respMissing.Body.Close()
	require.Equal(t, http.StatusUnauthorized, respMissing.StatusCode)
	require.Equal(t, "Bearer", respMissing.Header.Get("WWW-Authenticate"))

	// Rotate to k2 and verify unknown-kid refresh succeeds end-to-end with PHP.
	rotated.Store(true)
	tok2 := gojwt.NewWithClaims(gojwt.SigningMethodRS256, gojwt.MapClaims{"sub": "rotated-user", "exp": exp})
	tok2.Header["kid"] = "k2"
	signed2, err := tok2.SignedString(k2)
	require.NoError(t, err)

	req2, err := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"/", nil)
	require.NoError(t, err)
	req2.Header.Set("Authorization", "Bearer "+signed2)
	resp2, err := client.Do(req2)
	require.NoError(t, err)
	body2, err := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp2.StatusCode)

	var decoded workerResponse
	require.NoError(t, json.Unmarshal(body2, &decoded))
	require.Equal(t, "rotated-user", decoded.Attributes["jwt_sub"])
}

func TestHTTPIntegrationJWTWithRateLimiterChain(t *testing.T) {
	const secret = "chain-secret"
	client, baseURL := startRoadRunner(t, fmt.Sprintf(`
  middleware: [jwt, rate_limiter]
  jwt:
    algorithms: [HS256]
    secret: %q
    headers:
      X-Auth-Sub: sub
  rate_limiter:
    key: header
    header: X-Auth-Sub
    rate: 1
    interval: 1h
    burst: 1
    max_entries: 100
`, secret))

	exp := time.Now().Add(time.Minute).Unix()
	tokA := signHMAC(t, secret, gojwt.MapClaims{"sub": "alice", "exp": exp})
	tokB := signHMAC(t, secret, gojwt.MapClaims{"sub": "bob", "exp": exp})

	doReq := func(tok string) int {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"/", nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := client.Do(req)
		require.NoError(t, err)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	require.Equal(t, http.StatusOK, doReq(tokA))
	require.Equal(t, http.StatusTooManyRequests, doReq(tokA))
	require.Equal(t, http.StatusOK, doReq(tokB))
}

func TestHTTPIntegrationCookieAndQueryStrip(t *testing.T) {
	const secret = "cookie-query-secret"
	client, baseURL := startRoadRunner(t, fmt.Sprintf(`
  middleware: [jwt]
  jwt:
    algorithms: [HS256]
    secret: %q
    strip_token: true
    sources:
      - cookie: access_token
      - query: token
    attributes:
      jwt_sub: sub
`, secret))

	exp := time.Now().Add(time.Minute).Unix()
	tok := signHMAC(t, secret, gojwt.MapClaims{"sub": "cookie-user", "exp": exp})

	// 1. Cookie extraction strips access_token while keeping sibling cookie.
	reqCookie, err := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"/items", nil)
	require.NoError(t, err)
	reqCookie.AddCookie(&http.Cookie{Name: "access_token", Value: tok})
	reqCookie.AddCookie(&http.Cookie{Name: "session", Value: "keep"})
	respCookie, err := client.Do(reqCookie)
	require.NoError(t, err)
	bodyCookie, err := io.ReadAll(respCookie.Body)
	_ = respCookie.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, respCookie.StatusCode)

	var decCookie workerResponse
	require.NoError(t, json.Unmarshal(bodyCookie, &decCookie))
	require.Equal(t, "cookie-user", decCookie.Attributes["jwt_sub"])
	require.Equal(t, map[string]string{"session": "keep"}, decCookie.Cookies)

	// 2. Query extraction strips token while keeping sibling query param.
	reqQuery, err := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"/items?page=2&token="+tok, nil)
	require.NoError(t, err)
	respQuery, err := client.Do(reqQuery)
	require.NoError(t, err)
	bodyQuery, err := io.ReadAll(respQuery.Body)
	_ = respQuery.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, respQuery.StatusCode)

	var decQuery workerResponse
	require.NoError(t, json.Unmarshal(bodyQuery, &decQuery))
	require.Equal(t, "cookie-user", decQuery.Attributes["jwt_sub"])
	require.Equal(t, map[string]any{"page": "2"}, decQuery.Query)
}

func startRoadRunner(t *testing.T, httpSectionYAML string) (*http.Client, string) {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address := listener.Addr().String()
	require.NoError(t, listener.Close())

	cfg := &config.Plugin{
		Version: "2024.2.0",
		Type:    "yaml",
		ReadInCfg: fmt.Appendf(nil, `version: "3"
server:
  command: "php php_test_files/worker.php"
  relay: pipes
http:
  address: %q
%s
  pool:
    num_workers: 1
    allocate_timeout: 10s
    destroy_timeout: 5s
logs:
  mode: development
  level: error
`, address, httpSectionYAML),
	}

	container := endure.New(slog.LevelError, endure.GracefulShutdownTimeout(10*time.Second))
	require.NoError(t, container.RegisterAll(
		cfg,
		&logger.Plugin{},
		&server.Plugin{},
		&httpPlugin.Plugin{},
		&jwt.Plugin{},
		&ratelimiter.Plugin{},
	))
	require.NoError(t, container.Init())

	done := make(chan struct{})
	var wg sync.WaitGroup
	t.Cleanup(func() {
		if err := container.Stop(); err != nil {
			t.Errorf("stop container: %v", err)
		}
		close(done)
		wg.Wait()
	})
	results, err := container.Serve()
	require.NoError(t, err)
	wg.Go(func() {
		for {
			select {
			case result := <-results:
				if result == nil {
					return
				}
				t.Errorf("plugin %s: %v", result.VertexID, result.Error)
			case <-done:
				return
			}
		}
	})

	dialer := net.Dialer{Timeout: time.Second}
	require.Eventually(t, func() bool {
		conn, err := dialer.DialContext(t.Context(), "tcp", address)
		if err != nil {
			return false
		}
		_ = conn.Close()
		return true
	}, 15*time.Second, 20*time.Millisecond, "HTTP server did not become ready")

	transport := &http.Transport{DisableCompression: true}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 5 * time.Second}, "http://" + address
}

func headerValues(headers map[string][]string, name string) []string {
	for k, v := range headers {
		if http.CanonicalHeaderKey(k) == http.CanonicalHeaderKey(name) {
			return v
		}
	}
	return nil
}
