package jwt_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
	"github.com/roadrunner-server/config/v6"
	jwt "github.com/roadrunner-server/jwt/v6"
	"github.com/roadrunner-server/logger/v6"
	"github.com/stretchr/testify/require"
)

var (
	_ jwt.Configurer = (*config.Plugin)(nil)
	_ jwt.Logger     = (*logger.Log)(nil)
)

func TestConfigDecoder(t *testing.T) {
	const secret = "yaml-config-secret"
	futureExp := time.Now().Add(time.Minute).Unix()

	for _, tc := range []struct {
		name       string
		jwtYAML    string
		wantErr    bool
		errContain string
		method     string
		token      string
		wantStatus int
		checkResp  func(*testing.T, *http.Request)
	}{
		{
			name:    "defaults require exp and skip OPTIONS",
			jwtYAML: fmt.Sprintf(`{algorithms: [HS256], secret: %q}`, secret),
			method:  http.MethodOptions,
			// Missing token on OPTIONS must pass because skip_methods defaults to [OPTIONS].
			wantStatus: http.StatusNoContent,
		},
		{
			name:       "defaults reject token without exp",
			jwtYAML:    fmt.Sprintf(`{algorithms: [HS256], secret: %q}`, secret),
			method:     http.MethodGet,
			token:      signHMAC(t, secret, gojwt.MapClaims{"sub": "u1"}),
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "explicit require_exp false allows token without exp",
			jwtYAML:    fmt.Sprintf(`{algorithms: [HS256], secret: %q, require_exp: false}`, secret),
			method:     http.MethodGet,
			token:      signHMAC(t, secret, gojwt.MapClaims{"sub": "u1"}),
			wantStatus: http.StatusNoContent,
		},
		{
			name:       "explicit empty skip_methods enforces auth on OPTIONS",
			jwtYAML:    fmt.Sprintf(`{algorithms: [HS256], secret: %q, skip_methods: []}`, secret),
			method:     http.MethodOptions,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "explicit empty claims_attribute and header canonicalization",
			jwtYAML: fmt.Sprintf(`
    algorithms: [HS256]
    secret: %q
    claims_attribute: ""
    headers:
      X-Auth-Sub: sub
`, secret),
			method:     http.MethodGet,
			token:      signHMAC(t, secret, gojwt.MapClaims{"sub": "u-yaml", "exp": futureExp}),
			wantStatus: http.StatusNoContent,
			checkResp: func(t *testing.T, r *http.Request) {
				require.Equal(t, "u-yaml", r.Header.Get("X-Auth-Sub"))
			},
		},
		{
			name:       "explicit empty sources fails validation",
			jwtYAML:    fmt.Sprintf(`{algorithms: [HS256], secret: %q, sources: []}`, secret),
			wantErr:    true,
			errContain: "at least one entry",
		},
		{
			name: "reserved rr_parsed_body attribute rejected",
			jwtYAML: fmt.Sprintf(`
    algorithms: [HS256]
    secret: %q
    attributes:
      rr_parsed_body: sub
`, secret),
			wantErr:    true,
			errContain: "reserved by RoadRunner",
		},
		{
			name: "invalid characters in attributes key rejected",
			jwtYAML: fmt.Sprintf(`
    algorithms: [HS256]
    secret: %q
    attributes:
      "jwt$sub": sub
`, secret),
			wantErr:    true,
			errContain: "lowercase ASCII",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Plugin{
				Type: "yaml",
				ReadInCfg: fmt.Appendf(nil, `version: "3"
http:
  middleware: [jwt]
  jwt: %s
`, tc.jwtYAML),
			}
			require.NoError(t, cfg.Init())

			logPlugin := &logger.Plugin{}
			require.NoError(t, logPlugin.Init(cfg))
			t.Cleanup(func() {
				stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				require.NoError(t, logPlugin.Stop(stopCtx))
			})

			plugin := &jwt.Plugin{}
			err := plugin.Init(cfg, logPlugin.ServiceLogger())
			if tc.wantErr {
				require.ErrorContains(t, err, tc.errContain)
				return
			}
			require.NoError(t, err)
			t.Cleanup(func() {
				stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				require.NoError(t, plugin.Stop(stopCtx))
			})

			h := plugin.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.checkResp != nil {
					tc.checkResp(t, r)
				}
				w.WriteHeader(http.StatusNoContent)
			}))

			req := httptest.NewRequestWithContext(t.Context(), tc.method, "http://localhost/items", nil)
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			resp := httptest.NewRecorder()
			h.ServeHTTP(resp, req)
			require.Equal(t, tc.wantStatus, resp.Code)
		})
	}
}

func signHMAC(t *testing.T, secret string, claims gojwt.MapClaims) string {
	t.Helper()
	tok := gojwt.NewWithClaims(gojwt.SigningMethodHS256, claims)
	s, err := tok.SignedString([]byte(secret))
	require.NoError(t, err)
	return s
}
