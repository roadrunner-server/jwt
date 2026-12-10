package jwt

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json/v2"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MicahParks/jwkset"
	"github.com/golang-jwt/jwt/v5"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	rrcontext "github.com/roadrunner-server/context"
	"github.com/roadrunner-server/http/v6/attributes"
	"github.com/stretchr/testify/require"
)

type jwkEntry struct {
	key any
	kid string
	use jwkset.USE
	alg jwkset.ALG
}

func TestAllSupportedAlgorithms(t *testing.T) {
	hmacSecret := []byte("super-secret-hmac-key-32-bytes!!")
	rsaPriv := generateRSAPrivateKey(t)
	rsaPEM, err := encodePKIXPublicKeyPEM(&rsaPriv.PublicKey)
	require.NoError(t, err)

	p256Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p256PEM, err := encodePKIXPublicKeyPEM(&p256Priv.PublicKey)
	require.NoError(t, err)

	p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	p384PEM, err := encodePKIXPublicKeyPEM(&p384Priv.PublicKey)
	require.NoError(t, err)

	p521Priv, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	require.NoError(t, err)
	p521PEM, err := encodePKIXPublicKeyPEM(&p521Priv.PublicKey)
	require.NoError(t, err)

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	edPEM, err := encodePKIXPublicKeyPEM(edPub)
	require.NoError(t, err)

	exp := time.Now().Add(time.Minute).Unix()

	for _, tc := range []struct {
		name      string
		alg       string
		configure func(*Config)
		signKey   any
		method    jwt.SigningMethod
		wrongKey  any
	}{
		{"HS256", "HS256", func(c *Config) { c.Secret = string(hmacSecret) }, hmacSecret, jwt.SigningMethodHS256, []byte("wrong-secret-key-32-bytes!!!!!!!")},
		{"HS384", "HS384", func(c *Config) { c.Secret = string(hmacSecret) }, hmacSecret, jwt.SigningMethodHS384, []byte("wrong-secret-key-32-bytes!!!!!!!")},
		{"HS512", "HS512", func(c *Config) { c.Secret = string(hmacSecret) }, hmacSecret, jwt.SigningMethodHS512, []byte("wrong-secret-key-32-bytes!!!!!!!")},
		{"RS256", "RS256", func(c *Config) { c.PublicKey = rsaPEM }, rsaPriv, jwt.SigningMethodRS256, generateRSAPrivateKey(t)},
		{"RS384", "RS384", func(c *Config) { c.PublicKey = rsaPEM }, rsaPriv, jwt.SigningMethodRS384, generateRSAPrivateKey(t)},
		{"RS512", "RS512", func(c *Config) { c.PublicKey = rsaPEM }, rsaPriv, jwt.SigningMethodRS512, generateRSAPrivateKey(t)},
		{"PS256", "PS256", func(c *Config) { c.PublicKey = rsaPEM }, rsaPriv, jwt.SigningMethodPS256, generateRSAPrivateKey(t)},
		{"PS384", "PS384", func(c *Config) { c.PublicKey = rsaPEM }, rsaPriv, jwt.SigningMethodPS384, generateRSAPrivateKey(t)},
		{"PS512", "PS512", func(c *Config) { c.PublicKey = rsaPEM }, rsaPriv, jwt.SigningMethodPS512, generateRSAPrivateKey(t)},
		{"ES256", "ES256", func(c *Config) { c.PublicKey = p256PEM }, p256Priv, jwt.SigningMethodES256, mustGenerateECDSA(t, elliptic.P256())},
		{"ES384", "ES384", func(c *Config) { c.PublicKey = p384PEM }, p384Priv, jwt.SigningMethodES384, mustGenerateECDSA(t, elliptic.P384())},
		{"ES512", "ES512", func(c *Config) { c.PublicKey = p521PEM }, p521Priv, jwt.SigningMethodES512, mustGenerateECDSA(t, elliptic.P521())},
		{"EdDSA", "EdDSA", func(c *Config) { c.PublicKey = edPEM }, edPriv, jwt.SigningMethodEdDSA, mustGenerateEd25519(t)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newTestPlugin(t, func(c *Config) {
				c.Algorithms = []string{tc.alg}
				tc.configure(c)
			})
			h := p.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				require.NotNil(t, attributes.Get(r, defaultClaimsAttribute))
				w.WriteHeader(http.StatusOK)
			}))

			validTok := signToken(t, tc.method, tc.signKey, nil, jwt.MapClaims{"sub": "u1", "exp": exp})
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api", nil)
			req.Header.Set("Authorization", "Bearer "+validTok)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			require.Equal(t, http.StatusOK, w.Code)

			badTok := signToken(t, tc.method, tc.wrongKey, nil, jwt.MapClaims{"sub": "u1", "exp": exp})
			reqBad := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api", nil)
			reqBad.Header.Set("Authorization", "Bearer "+badTok)
			wBad := httptest.NewRecorder()
			h.ServeHTTP(wBad, reqBad)
			require.Equal(t, http.StatusUnauthorized, wBad.Code)
		})
	}
}

func TestKeyVariantsAndSecurityRejections(t *testing.T) {
	dir := t.TempDir()
	rawSecret := []byte("decoded-binary-secret-key-123456")
	b64Secret := base64.StdEncoding.EncodeToString(rawSecret)

	rsaPriv := generateRSAPrivateKey(t)
	pkcs1PEM := string(pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: x509.MarshalPKCS1PublicKey(&rsaPriv.PublicKey),
	}))
	pubFile := filepath.Join(dir, "rsa.pem")
	require.NoError(t, os.WriteFile(pubFile, []byte(pkcs1PEM), 0o600))

	certPEM := generateSelfSignedCertPEM(t, rsaPriv)
	rsaPKIXPEM, err := encodePKIXPublicKeyPEM(&rsaPriv.PublicKey)
	require.NoError(t, err)

	exp := time.Now().Add(time.Minute).Unix()

	for _, tc := range []struct {
		name       string
		configure  func(*Config)
		token      string
		wantStatus int
	}{
		{
			name: "base64 secret accepts valid token",
			configure: func(c *Config) {
				c.Algorithms = []string{"HS256"}
				c.Secret = b64Secret
				c.SecretBase64 = true
			},
			token:      signToken(t, jwt.SigningMethodHS256, rawSecret, nil, jwt.MapClaims{"exp": exp}),
			wantStatus: http.StatusOK,
		},
		{
			name: "public_key_file PKCS1 accepts valid token",
			configure: func(c *Config) {
				c.Algorithms = []string{"RS256"}
				c.PublicKeyFile = pubFile
			},
			token:      signToken(t, jwt.SigningMethodRS256, rsaPriv, nil, jwt.MapClaims{"exp": exp}),
			wantStatus: http.StatusOK,
		},
		{
			name: "X509 certificate PEM accepts valid token",
			configure: func(c *Config) {
				c.Algorithms = []string{"RS256"}
				c.PublicKey = certPEM
			},
			token:      signToken(t, jwt.SigningMethodRS256, rsaPriv, nil, jwt.MapClaims{"exp": exp}),
			wantStatus: http.StatusOK,
		},
		{
			name: "alg none token rejected",
			configure: func(c *Config) {
				c.Algorithms = []string{"RS256"}
				c.PublicKey = rsaPKIXPEM
			},
			token:      buildAlgNoneToken(t, jwt.MapClaims{"sub": "admin", "exp": exp}),
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "HS256 confusion using RSA public key rejected",
			configure: func(c *Config) {
				c.Algorithms = []string{"RS256"}
				c.PublicKey = rsaPKIXPEM
			},
			token:      signToken(t, jwt.SigningMethodHS256, []byte(rsaPKIXPEM), nil, jwt.MapClaims{"sub": "admin", "exp": exp}),
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "RS256 rejected when only PS256 allowed",
			configure: func(c *Config) {
				c.Algorithms = []string{"PS256"}
				c.PublicKey = rsaPKIXPEM
			},
			token:      signToken(t, jwt.SigningMethodRS256, rsaPriv, nil, jwt.MapClaims{"sub": "admin", "exp": exp}),
			wantStatus: http.StatusUnauthorized,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newTestPlugin(t, tc.configure)
			h := p.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			req.Header.Set("Authorization", "Bearer "+tc.token)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			require.Equal(t, tc.wantStatus, w.Code)
		})
	}
}

func TestClaimValidation(t *testing.T) {
	const secret = "claim-validation-secret"
	now := time.Now()
	futureExp := now.Add(5 * time.Minute).Unix()
	pastExp := now.Add(-10 * time.Second).Unix()
	futureNbf := now.Add(10 * time.Second).Unix()

	for _, tc := range []struct {
		name       string
		configure  func(*Config)
		header     map[string]any
		claims     jwt.MapClaims
		wantStatus int
	}{
		{
			name:       "expired token rejected",
			claims:     jwt.MapClaims{"exp": pastExp},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "missing exp rejected by default",
			claims:     jwt.MapClaims{"sub": "u1"},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "missing exp allowed when require_exp false",
			configure:  func(c *Config) { c.RequireExp = false },
			claims:     jwt.MapClaims{"sub": "u1"},
			wantStatus: http.StatusOK,
		},
		{
			name:       "future nbf rejected",
			claims:     jwt.MapClaims{"exp": futureExp, "nbf": futureNbf},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "missing nbf rejected when require_nbf true",
			configure:  func(c *Config) { c.RequireNbf = true },
			claims:     jwt.MapClaims{"exp": futureExp},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "expired within leeway allowed",
			configure:  func(c *Config) { c.Leeway = 30 * time.Second },
			claims:     jwt.MapClaims{"exp": pastExp},
			wantStatus: http.StatusOK,
		},
		{
			name:       "future nbf within leeway allowed",
			configure:  func(c *Config) { c.Leeway = 30 * time.Second },
			claims:     jwt.MapClaims{"exp": futureExp, "nbf": futureNbf},
			wantStatus: http.StatusOK,
		},
		{
			name:       "issuer match",
			configure:  func(c *Config) { c.Issuers = []string{"https://idp-a", "https://idp-b"} },
			claims:     jwt.MapClaims{"exp": futureExp, "iss": "https://idp-b"},
			wantStatus: http.StatusOK,
		},
		{
			name:       "issuer mismatch",
			configure:  func(c *Config) { c.Issuers = []string{"https://idp-a"} },
			claims:     jwt.MapClaims{"exp": futureExp, "iss": "https://evil"},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "audience array match",
			configure:  func(c *Config) { c.Audiences = []string{"api-a", "api-b"} },
			claims:     jwt.MapClaims{"exp": futureExp, "aud": []string{"other", "api-b"}},
			wantStatus: http.StatusOK,
		},
		{
			name:       "audience string mismatch",
			configure:  func(c *Config) { c.Audiences = []string{"api-a"} },
			claims:     jwt.MapClaims{"exp": futureExp, "aud": "api-c"},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "typ case insensitive match",
			configure:  func(c *Config) { c.Types = []string{"at+jwt"} },
			header:     map[string]any{"typ": "AT+JWT"},
			claims:     jwt.MapClaims{"exp": futureExp},
			wantStatus: http.StatusOK,
		},
		{
			name:       "typ mismatch",
			configure:  func(c *Config) { c.Types = []string{"at+jwt"} },
			header:     map[string]any{"typ": "JWT"},
			claims:     jwt.MapClaims{"exp": futureExp},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "typ missing rejected when configured",
			configure:  func(c *Config) { c.Types = []string{"at+jwt"} },
			claims:     jwt.MapClaims{"exp": futureExp},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "require_sub missing rejected",
			configure:  func(c *Config) { c.RequireSub = true },
			claims:     jwt.MapClaims{"exp": futureExp},
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "require_sub present allowed",
			configure:  func(c *Config) { c.RequireSub = true },
			claims:     jwt.MapClaims{"exp": futureExp, "sub": "u-1"},
			wantStatus: http.StatusOK,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newTestPlugin(t, func(c *Config) {
				c.Algorithms = []string{"HS256"}
				c.Secret = secret
				if tc.configure != nil {
					tc.configure(c)
				}
			})
			tok := signToken(t, jwt.SigningMethodHS256, []byte(secret), tc.header, tc.claims)
			h := p.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			require.Equal(t, tc.wantStatus, w.Code)
		})
	}
}

func TestJWKSFile(t *testing.T) {
	k1 := generateRSAPrivateKey(t)
	k2 := generateRSAPrivateKey(t)
	kEnc := generateRSAPrivateKey(t)
	kNoUse := mustGenerateECDSA(t, elliptic.P256())

	jwksPath := filepath.Join(t.TempDir(), "jwks.json")
	raw := createJWKSMarshalJSON(t, []jwkEntry{
		{key: &k1.PublicKey, kid: "rsa-1", use: jwkset.UseSig, alg: jwkset.AlgRS256},
		{key: &k2.PublicKey, kid: "rsa-2", use: jwkset.UseSig, alg: jwkset.AlgRS256},
		{key: &kEnc.PublicKey, kid: "rsa-enc", use: jwkset.UseEnc, alg: jwkset.AlgRS256},
		{key: &kNoUse.PublicKey, kid: "ec-nouse"},
	})
	require.NoError(t, os.WriteFile(jwksPath, raw, 0o600))

	p := newTestPlugin(t, func(c *Config) {
		c.Algorithms = []string{"RS256", "ES256"}
		c.JWKSFile = jwksPath
	})
	h := p.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	exp := time.Now().Add(time.Minute).Unix()
	for _, tc := range []struct {
		name       string
		token      string
		wantStatus int
	}{
		{
			name:       "kid rsa-1 valid",
			token:      signToken(t, jwt.SigningMethodRS256, k1, map[string]any{"kid": "rsa-1"}, jwt.MapClaims{"exp": exp}),
			wantStatus: http.StatusOK,
		},
		{
			name:       "kid rsa-2 valid",
			token:      signToken(t, jwt.SigningMethodRS256, k2, map[string]any{"kid": "rsa-2"}, jwt.MapClaims{"exp": exp}),
			wantStatus: http.StatusOK,
		},
		{
			name:       "omitted use valid",
			token:      signToken(t, jwt.SigningMethodES256, kNoUse, map[string]any{"kid": "ec-nouse"}, jwt.MapClaims{"exp": exp}),
			wantStatus: http.StatusOK,
		},
		{
			name:       "missing kid verifies against key set",
			token:      signToken(t, jwt.SigningMethodRS256, k2, nil, jwt.MapClaims{"exp": exp}),
			wantStatus: http.StatusOK,
		},
		{
			name:       "use enc rejected",
			token:      signToken(t, jwt.SigningMethodRS256, kEnc, map[string]any{"kid": "rsa-enc"}, jwt.MapClaims{"exp": exp}),
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "unknown kid rejected",
			token:      signToken(t, jwt.SigningMethodRS256, k1, map[string]any{"kid": "missing"}, jwt.MapClaims{"exp": exp}),
			wantStatus: http.StatusUnauthorized,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			req.Header.Set("Authorization", "Bearer "+tc.token)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			require.Equal(t, tc.wantStatus, w.Code)
		})
	}
}

func TestJWKSURIRotationRateLimitAndTLS(t *testing.T) {
	t.Run("startup fails fast when JWKS endpoint errors", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		p := &Plugin{}
		err := p.Init(stubConfigurer{
			hasHTTP:    true,
			hasSection: true,
			configure: func(c *Config) {
				c.Algorithms = []string{"RS256"}
				c.JWKSURI = srv.URL
			},
		}, stubLogger{})
		require.ErrorContains(t, err, "fetch initial jwks_uri")
		require.NoError(t, p.Stop(t.Context()))
	})

	t.Run("rotation via unknown kid and rate limit", func(t *testing.T) {
		k1 := generateRSAPrivateKey(t)
		k2 := generateRSAPrivateKey(t)
		var rotate atomic.Bool
		var fetches atomic.Int32

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fetches.Add(1)
			entries := []jwkEntry{{key: &k1.PublicKey, kid: "k1", use: jwkset.UseSig, alg: jwkset.AlgRS256}}
			if rotate.Load() {
				entries = append(entries, jwkEntry{key: &k2.PublicKey, kid: "k2", use: jwkset.UseSig, alg: jwkset.AlgRS256})
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(createJWKSMarshalJSON(t, entries))
		}))
		defer srv.Close()

		p := newTestPlugin(t, func(c *Config) {
			c.Algorithms = []string{"RS256"}
			c.JWKSURI = srv.URL
			c.JWKSRefreshInterval = time.Hour
			c.JWKSUnknownKIDRateLimit = time.Minute
		})
		require.Equal(t, int32(1), fetches.Load())

		h := p.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		exp := time.Now().Add(time.Minute).Unix()

		// Unknown kid while rate limit burst=1 is available triggers one refresh.
		rotate.Store(true)
		tok2 := signToken(t, jwt.SigningMethodRS256, k2, map[string]any{"kid": "k2"}, jwt.MapClaims{"exp": exp})
		req2 := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		req2.Header.Set("Authorization", "Bearer "+tok2)
		w2 := httptest.NewRecorder()
		h.ServeHTTP(w2, req2)
		require.Equal(t, http.StatusOK, w2.Code)
		require.Equal(t, int32(2), fetches.Load())

		// Repeated unknown kids within cooldown must not hammer the remote JWKS server.
		for range 5 {
			tokUnknown := signToken(t, jwt.SigningMethodRS256, k1, map[string]any{"kid": "k3"}, jwt.MapClaims{"exp": exp})
			reqU := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
			reqU.Header.Set("Authorization", "Bearer "+tokUnknown)
			wU := httptest.NewRecorder()
			h.ServeHTTP(wU, reqU)
			require.Equal(t, http.StatusUnauthorized, wU.Code)
		}
		require.Equal(t, int32(2), fetches.Load())
	})

	t.Run("custom jwks_root_ca verifies TLS server", func(t *testing.T) {
		k1 := generateRSAPrivateKey(t)
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(createJWKSMarshalJSON(t, []jwkEntry{{key: &k1.PublicKey, kid: "k1", use: jwkset.UseSig}}))
		}))
		defer srv.Close()

		caPath := filepath.Join(t.TempDir(), "ca.pem")
		caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
		require.NoError(t, os.WriteFile(caPath, caPEM, 0o600))

		// Without custom CA, TLS verification fails.
		err := (&Plugin{}).Init(stubConfigurer{
			hasHTTP:    true,
			hasSection: true,
			configure: func(c *Config) {
				c.Algorithms = []string{"RS256"}
				c.JWKSURI = srv.URL
			},
		}, stubLogger{})
		require.Error(t, err)

		// With jwks_root_ca, TLS verification succeeds.
		p := newTestPlugin(t, func(c *Config) {
			c.Algorithms = []string{"RS256"}
			c.JWKSURI = srv.URL
			c.JWKSRootCA = caPath
		})
		h := p.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		tok := signToken(t, jwt.SigningMethodRS256, k1, map[string]any{"kid": "k1"}, jwt.MapClaims{"exp": time.Now().Add(time.Minute).Unix()})
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code)
	})

	t.Run("warns on non-loopback HTTP JWKS URI", func(t *testing.T) {
		var buf bytes.Buffer
		log := slog.New(slog.NewTextHandler(&buf, nil))

		err := (&Plugin{}).Init(stubConfigurer{
			hasHTTP:    true,
			hasSection: true,
			configure: func(c *Config) {
				c.Algorithms = []string{"RS256"}
				c.JWKSURI = "http://invalid.invalid/jwks.json"
				c.JWKSTimeout = 10 * time.Millisecond
			},
		}, stubLogger{log: log})
		require.Error(t, err)
		require.Contains(t, buf.String(), "using insecure HTTP scheme for jwks_uri")
	})
}

func TestTokenExtractionAndStrip(t *testing.T) {
	const secret = "extractor-test-secret"
	exp := time.Now().Add(time.Minute).Unix()
	valid := signToken(t, jwt.SigningMethodHS256, []byte(secret), nil, jwt.MapClaims{"sub": "u1", "exp": exp})

	for _, tc := range []struct {
		name       string
		sources    []Source
		strip      bool
		setupReq   func(*http.Request)
		wantStatus int
		wantAuth   string
		checkReq   func(*testing.T, *http.Request)
	}{
		{
			name: "lowercase bearer prefix accepted",
			setupReq: func(r *http.Request) {
				r.Header.Set("Authorization", "bearer "+valid)
			},
			wantStatus: http.StatusOK,
			checkReq: func(t *testing.T, r *http.Request) {
				require.NotEmpty(t, r.Header.Get("Authorization"))
			},
		},
		{
			name:  "header strip_token removes Authorization",
			strip: true,
			setupReq: func(r *http.Request) {
				r.Header.Set("Authorization", "Bearer "+valid)
			},
			wantStatus: http.StatusOK,
			checkReq: func(t *testing.T, r *http.Request) {
				require.Empty(t, r.Header.Get("Authorization"))
			},
		},
		{
			name: "Authorization Basic treated as absent for Bearer source",
			setupReq: func(r *http.Request) {
				r.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
			},
			wantStatus: http.StatusUnauthorized,
			wantAuth:   "Bearer",
		},
		{
			name: "empty Bearer token returns invalid_token",
			setupReq: func(r *http.Request) {
				r.Header.Set("Authorization", "Bearer   ")
			},
			wantStatus: http.StatusUnauthorized,
			wantAuth:   `Bearer error="invalid_token"`,
		},
		{
			name: "duplicate Bearer headers rejected",
			setupReq: func(r *http.Request) {
				r.Header.Add("Authorization", "Bearer "+valid)
				r.Header.Add("Authorization", "Bearer "+valid)
			},
			wantStatus: http.StatusUnauthorized,
			wantAuth:   `Bearer error="invalid_token"`,
		},
		{
			name: "invalid header does not fall back to valid cookie",
			sources: []Source{
				{Header: "Authorization", Prefix: "Bearer "},
				{Cookie: "access_token"},
			},
			setupReq: func(r *http.Request) {
				r.Header.Set("Authorization", "Bearer bad.token.value")
				r.AddCookie(&http.Cookie{Name: "access_token", Value: valid})
			},
			wantStatus: http.StatusUnauthorized,
			wantAuth:   `Bearer error="invalid_token"`,
		},
		{
			name: "Basic header falls back to cookie",
			sources: []Source{
				{Header: "Authorization", Prefix: "Bearer "},
				{Cookie: "access_token"},
			},
			strip: true,
			setupReq: func(r *http.Request) {
				r.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
				r.AddCookie(&http.Cookie{Name: "access_token", Value: valid})
				r.AddCookie(&http.Cookie{Name: "session", Value: "keep-me"})
			},
			wantStatus: http.StatusOK,
			checkReq: func(t *testing.T, r *http.Request) {
				_, err := r.Cookie("access_token")
				require.ErrorIs(t, err, http.ErrNoCookie)
				c, err := r.Cookie("session")
				require.NoError(t, err)
				require.Equal(t, "keep-me", c.Value)
			},
		},
		{
			name:    "custom raw header",
			sources: []Source{{Header: "X-Api-Token"}},
			setupReq: func(r *http.Request) {
				r.Header.Set("X-Api-Token", valid)
			},
			wantStatus: http.StatusOK,
		},
		{
			name:    "query source strips only token parameter",
			sources: []Source{{Query: "token"}},
			strip:   true,
			setupReq: func(r *http.Request) {
				r.URL.RawQuery = "page=2&token=" + valid
			},
			wantStatus: http.StatusOK,
			checkReq: func(t *testing.T, r *http.Request) {
				require.Equal(t, "page=2", r.URL.RawQuery)
			},
		},
		{
			name:    "query strip clears dangling ForceQuery",
			sources: []Source{{Query: "token"}},
			strip:   true,
			setupReq: func(r *http.Request) {
				r.URL.ForceQuery = true
				r.URL.RawQuery = "token=" + valid
			},
			wantStatus: http.StatusOK,
			checkReq: func(t *testing.T, r *http.Request) {
				require.Empty(t, r.URL.RawQuery)
				require.False(t, r.URL.ForceQuery)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &Plugin{}
			err := p.Init(stubConfigurer{
				hasHTTP:    true,
				hasSection: true,
				hasSources: len(tc.sources) > 0,
				configure: func(c *Config) {
					c.Algorithms = []string{"HS256"}
					c.Secret = secret
					c.Sources = tc.sources
					c.StripToken = tc.strip
				},
			}, stubLogger{})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, p.Stop(t.Context())) })

			h := p.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.checkReq != nil {
					tc.checkReq(t, r)
				}
				w.WriteHeader(http.StatusOK)
			}))
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/items", nil)
			tc.setupReq(req)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			require.Equal(t, tc.wantStatus, w.Code)
			if tc.wantAuth != "" {
				require.Equal(t, tc.wantAuth, w.Header().Get("WWW-Authenticate"))
			}
		})
	}
}

func TestRouteScopingModeHeadersAndMetrics(t *testing.T) {
	const secret = "scoping-secret"
	exp := time.Now().Add(time.Minute).Unix()
	valid := signToken(t, jwt.SigningMethodHS256, []byte(secret), nil, jwt.MapClaims{
		"sub":                         "user-42",
		"exp":                         exp,
		"big_id":                      int64(9007199254740993),
		"verified":                    true,
		"roles":                       []string{"admin", "editor"},
		"nested":                      map[string]any{"team": "core"},
		"https://example.com/custom":  "custom-val",
		"bad_crlf":                    "ok\r\nEvil: injected",
		"empty_nil":                   nil,
		"realm_access":                map[string]any{"primary": "owner"},
	})

	var warnBuf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&warnBuf, nil))

	p := &Plugin{}
	err := p.Init(stubConfigurer{
		hasHTTP:    true,
		hasSection: true,
		configure: func(c *Config) {
			c.Algorithms = []string{"HS256"}
			c.Secret = secret
			c.Mode = ModeOptional
			c.IncludePaths = []string{"/api/**"}
			c.SkipPaths = []string{"/api/public/**", "/api/login"}
			c.Attributes = map[string]string{
				"jwt_sub":    "sub",
				"jwt_big_id": "big_id",
				"jwt_roles":  "roles",
				"jwt_team":   "nested.team",
				"jwt_url":    "https://example.com/custom",
				"jwt_none":   "empty_nil",
			}
			c.Headers = map[string]string{
				"X-Auth-Sub":    "sub",
				"X-Auth-CRLF":   "bad_crlf",
				"X-Auth-Verify": "verified",
			}
		},
	}, stubLogger{log: log})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, p.Stop(t.Context())) })

	h := p.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Spoofed headers must never survive even on skipped or anonymous routes.
		if r.URL.Path != "/api/protected" || r.Header.Get("Authorization") == "" {
			require.Empty(t, r.Header.Get("X-Auth-Sub"))
			w.WriteHeader(http.StatusOK)
			return
		}
		require.Equal(t, "user-42", r.Header.Get("X-Auth-Sub"))
		require.Equal(t, "true", r.Header.Get("X-Auth-Verify"))
		require.Empty(t, r.Header.Get("X-Auth-CRLF"))

		all := attributes.All(r)
		require.Equal(t, []string{"user-42"}, all["jwt_sub"])
		require.Equal(t, []string{"9007199254740993"}, all["jwt_big_id"])
		require.Equal(t, []string{"admin,editor"}, all["jwt_roles"])
		require.Equal(t, []string{"core"}, all["jwt_team"])
		require.Equal(t, []string{"custom-val"}, all["jwt_url"])
		_, hasNil := all["jwt_none"]
		require.False(t, hasNil)

		var parsedClaims map[string]any
		require.Len(t, all["jwt_claims"], 1)
		require.NoError(t, json.Unmarshal([]byte(all["jwt_claims"][0]), &parsedClaims))
		require.Equal(t, "owner", parsedClaims["realm_access"].(map[string]any)["primary"])
		w.WriteHeader(http.StatusOK)
	}))

	// 1. OPTIONS method skipped, spoofed header stripped.
	reqOpt := httptest.NewRequestWithContext(t.Context(), http.MethodOptions, "/api/protected", nil)
	reqOpt.Header.Set("X-Auth-Sub", "spoofed")
	wOpt := httptest.NewRecorder()
	h.ServeHTTP(wOpt, reqOpt)
	require.Equal(t, http.StatusOK, wOpt.Code)

	// 2. Skip path /api/login skipped, spoofed header stripped.
	reqLogin := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/login", nil)
	reqLogin.Header.Set("X-Auth-Sub", "spoofed")
	wLogin := httptest.NewRecorder()
	h.ServeHTTP(wLogin, reqLogin)
	require.Equal(t, http.StatusOK, wLogin.Code)

	// 3. Traversal /api/public/../protected resolves to /api/protected (anonymous in optional mode).
	reqTrav := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/public/../protected", nil)
	reqTrav.Header.Set("X-Auth-Sub", "spoofed")
	wTrav := httptest.NewRecorder()
	h.ServeHTTP(wTrav, reqTrav)
	require.Equal(t, http.StatusOK, wTrav.Code)

	// 4. Invalid token rejected even in optional mode; HEAD omits body.
	reqHead := httptest.NewRequestWithContext(t.Context(), http.MethodHead, "/api/protected", nil)
	reqHead.Header.Set("Authorization", "Bearer bad.token.here")
	wHead := httptest.NewRecorder()
	h.ServeHTTP(wHead, reqHead)
	require.Equal(t, http.StatusUnauthorized, wHead.Code)
	require.Equal(t, `Bearer error="invalid_token"`, wHead.Header().Get("WWW-Authenticate"))
	require.Equal(t, "no-store", wHead.Header().Get("Cache-Control"))
	require.Equal(t, "nosniff", wHead.Header().Get("X-Content-Type-Options"))
	require.Empty(t, wHead.Body.String())

	// 5. Valid token populates attributes and headers cleanly, skipping CRLF header.
	reqValid := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/protected", nil)
	reqValid.Header.Set("Authorization", "Bearer "+valid)
	reqValid.Header.Set("X-Auth-Sub", "spoofed")
	reqValid.Header.Set("X-Auth-CRLF", "spoofed")
	wValid := httptest.NewRecorder()
	h.ServeHTTP(wValid, reqValid)
	require.Equal(t, http.StatusOK, wValid.Code)
	require.Contains(t, warnBuf.String(), "skipping claim header with invalid field value")

	// Check metrics counts.
	collectors := p.MetricsCollector()
	require.Len(t, collectors, 1)
	reg := prometheus.NewRegistry()
	require.NoError(t, reg.Register(collectors[0]))
	mfs, err := reg.Gather()
	require.NoError(t, err)
	counts := metricCounts(t, mfs, "rr_http_jwt_requests_total")
	require.Equal(t, float64(2), counts[statusSkipped])
	require.Equal(t, float64(1), counts[statusAnonymous])
	require.Equal(t, float64(1), counts[statusRejected])
	require.Equal(t, float64(1), counts[statusValid])
}

func TestSkipMethodsExplicitEmpty(t *testing.T) {
	const secret = "skip-methods-secret"
	p := &Plugin{}
	err := p.Init(stubConfigurer{
		hasHTTP:        true,
		hasSection:     true,
		hasSkipMethods: true,
		configure: func(c *Config) {
			c.Algorithms = []string{"HS256"}
			c.Secret = secret
			c.SkipMethods = []string{}
		},
	}, stubLogger{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, p.Stop(t.Context())) })

	h := p.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequestWithContext(t.Context(), http.MethodOptions, "/", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	require.Equal(t, http.StatusUnauthorized, w.Code)
}

func TestIncludeAndSkipPathsMatrix(t *testing.T) {
	const secret = "path-matrix-secret"
	p := newTestPlugin(t, func(c *Config) {
		c.Algorithms = []string{"HS256"}
		c.Secret = secret
		c.IncludePaths = []string{"/api/**"}
		c.SkipPaths = []string{"/api/public/**", "/api/health"}
	})
	h := p.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for _, tc := range []struct {
		name       string
		target     string
		wantStatus int
	}{
		{name: "root skipped when outside include_paths", target: "/", wantStatus: http.StatusOK},
		{name: "empty path cleaned to root skipped", target: "", wantStatus: http.StatusOK},
		{name: "unrelated prefix skipped", target: "/api-v2/items", wantStatus: http.StatusOK},
		{name: "exact base path under doublestar protected", target: "/api", wantStatus: http.StatusUnauthorized},
		{name: "trailing slash base path protected", target: "/api/", wantStatus: http.StatusUnauthorized},
		{name: "nested api path protected", target: "/api/v1/users", wantStatus: http.StatusUnauthorized},
		{name: "exact skip path bypasses auth", target: "/api/health", wantStatus: http.StatusOK},
		{name: "nested skip path bypasses auth", target: "/api/public/docs/intro", wantStatus: http.StatusOK},
		{name: "traversal out of skip path protected", target: "/api/public/../secret", wantStatus: http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://localhost"+tc.target, nil)
			if tc.target == "" {
				req.URL.Path = ""
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			require.Equal(t, tc.wantStatus, w.Code)
		})
	}
}

func TestClaimPropagationEdgeCases(t *testing.T) {
	const secret = "claim-edge-secret"
	exp := time.Now().Add(time.Minute).Unix()

	t.Run("claims_attribute empty disables full json attribute", func(t *testing.T) {
		p := newTestPlugin(t, func(c *Config) {
			c.Algorithms = []string{"HS256"}
			c.Secret = secret
			c.ClaimsAttribute = ""
			c.Attributes = map[string]string{
				"jwt_sub":     "sub",
				"jwt_empty":   "empty_arr",
				"jwt_obj":     "meta",
				"jwt_arr_obj": "items",
			}
		})
		tok := signToken(t, jwt.SigningMethodHS256, []byte(secret), nil, jwt.MapClaims{
			"sub":       "u-9",
			"exp":       exp,
			"empty_arr": []any{},
			"meta":      map[string]any{"b": 2, "a": 1},
			"items":     []any{map[string]any{"id": 1}},
		})
		h := p.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			all := attributes.All(r)
			_, hasFull := all[defaultClaimsAttribute]
			require.False(t, hasFull)
			require.Equal(t, []string{"u-9"}, all["jwt_sub"])
			require.Equal(t, []string{""}, all["jwt_empty"])
			require.Equal(t, []string{`{"a":1,"b":2}`}, all["jwt_obj"])
			require.Equal(t, []string{`[{"id":1}]`}, all["jwt_arr_obj"])
			w.WriteHeader(http.StatusOK)
		}))
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code)
	})

	t.Run("preserves existing map[string]string context attributes", func(t *testing.T) {
		p := newTestPlugin(t, func(c *Config) {
			c.Algorithms = []string{"HS256"}
			c.Secret = secret
			c.Attributes = map[string]string{"jwt_sub": "sub"}
		})
		tok := signToken(t, jwt.SigningMethodHS256, []byte(secret), nil, jwt.MapClaims{"sub": "u-10", "exp": exp})
		h := p.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			all := attributes.All(r)
			require.Equal(t, []string{"val"}, all["preexisting"])
			require.Equal(t, []string{"u-10"}, all["jwt_sub"])
			w.WriteHeader(http.StatusOK)
		}))

		ctx := context.WithValue(t.Context(), rrcontext.PsrContextKey, map[string]string{"preexisting": "val"})
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code)
	})

	t.Run("Stop cancels remote JWKS refresh goroutine", func(t *testing.T) {
		k1 := generateRSAPrivateKey(t)
		var fetches atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fetches.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(createJWKSMarshalJSON(t, []jwkEntry{{key: &k1.PublicKey, kid: "k1"}}))
		}))
		defer srv.Close()

		p := &Plugin{}
		require.NoError(t, p.Init(stubConfigurer{
			hasHTTP:    true,
			hasSection: true,
			configure: func(c *Config) {
				c.Algorithms = []string{"RS256"}
				c.JWKSURI = srv.URL
				c.JWKSRefreshInterval = 15 * time.Millisecond
			},
		}, stubLogger{}))

		require.Eventually(t, func() bool {
			return fetches.Load() >= 2
		}, time.Second, 10*time.Millisecond)
		require.NoError(t, p.Stop(t.Context()))
		afterStop := fetches.Load()
		time.Sleep(60 * time.Millisecond)
		require.LessOrEqual(t, fetches.Load(), afterStop+1)
	})
	t.Run("background refresh failure logs warning and retains cached keys", func(t *testing.T) {
		k1 := generateRSAPrivateKey(t)
		var failRefresh atomic.Bool
		var fetches atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fetches.Add(1)
			if failRefresh.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(createJWKSMarshalJSON(t, []jwkEntry{{key: &k1.PublicKey, kid: "k1", use: jwkset.UseSig}}))
		}))
		defer srv.Close()

		var warnBuf lockedBuffer
		log := slog.New(slog.NewTextHandler(&warnBuf, nil))
		p := &Plugin{}
		require.NoError(t, p.Init(stubConfigurer{
			hasHTTP:    true,
			hasSection: true,
			configure: func(c *Config) {
				c.Algorithms = []string{"RS256"}
				c.JWKSURI = srv.URL
				c.JWKSRefreshInterval = 15 * time.Millisecond
			},
		}, stubLogger{log: log}))
		t.Cleanup(func() {
			stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			require.NoError(t, p.Stop(stopCtx))
		})

		failRefresh.Store(true)
		require.Eventually(t, func() bool {
			return fetches.Load() >= 2 && bytes.Contains(warnBuf.Bytes(), []byte("failed to refresh remote JWK set"))
		}, time.Second, 10*time.Millisecond)

		h := p.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		tok := signToken(t, jwt.SigningMethodRS256, k1, map[string]any{"kid": "k1"}, jwt.MapClaims{
			"exp": time.Now().Add(time.Minute).Unix(),
		})
		req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code)
	})
}

func generateRSAPrivateKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return key
}

func generateRSAKeyPairPEM(t *testing.T) string {
	t.Helper()
	priv := generateRSAPrivateKey(t)
	pubPEM, err := encodePKIXPublicKeyPEM(&priv.PublicKey)
	require.NoError(t, err)
	return pubPEM
}

func generateECDSAKeyPairPEM(t *testing.T, curve elliptic.Curve) string {
	t.Helper()
	priv := mustGenerateECDSA(t, curve)
	pubPEM, err := encodePKIXPublicKeyPEM(&priv.PublicKey)
	require.NoError(t, err)
	return pubPEM
}

func mustGenerateECDSA(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	return priv
}

func generateEd25519KeyPairPEM(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	pubPEM, err := encodePKIXPublicKeyPEM(pub)
	require.NoError(t, err)
	return pubPEM
}

func mustGenerateEd25519(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return priv
}

func encodePKIXPublicKeyPEM(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

func generateSelfSignedCertPEM(t *testing.T, priv *rsa.PrivateKey) string {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "jwt-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func createJWKSMarshalJSON(t *testing.T, entries []jwkEntry) []byte {
	t.Helper()
	store := jwkset.NewMemoryStorage()
	for _, entry := range entries {
		jwk, err := jwkset.NewJWKFromKey(entry.key, jwkset.JWKOptions{
			Metadata: jwkset.JWKMetadataOptions{
				KID: entry.kid,
				USE: entry.use,
				ALG: entry.alg,
			},
		})
		require.NoError(t, err)
		require.NoError(t, store.KeyWrite(t.Context(), jwk))
	}
	raw, err := store.JSONPublic(t.Context())
	require.NoError(t, err)
	return raw
}

func signToken(t *testing.T, method jwt.SigningMethod, key any, headers map[string]any, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(method, claims)
	for k, v := range headers {
		tok.Header[k] = v
	}
	signed, err := tok.SignedString(key)
	require.NoError(t, err)
	return signed
}

func buildAlgNoneToken(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	headerJSON := []byte(`{"alg":"none","typ":"JWT"}`)
	claimsJSON, err := json.Marshal(claims)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON) + "."
}

func metricCounts(t *testing.T, families []*dto.MetricFamily, name string) map[string]float64 {
	t.Helper()
	out := make(map[string]float64)
	for _, mf := range families {
		if mf.GetName() != name {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, lp := range m.GetLabel() {
				if lp.GetName() == "status" {
					out[lp.GetValue()] = m.GetCounter().GetValue()
				}
			}
		}
	}
	return out
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.Clone(b.buf.Bytes())
}
