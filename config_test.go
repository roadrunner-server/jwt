package jwt

import (
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/roadrunner-server/errors"
	"github.com/stretchr/testify/require"
)

type stubConfigurer struct {
	hasHTTP        bool
	hasSection     bool
	hasSources     bool
	hasSkipMethods bool
	configure      func(*Config)
	err            error
}

func (s stubConfigurer) Has(name string) bool {
	switch name {
	case "http":
		return s.hasHTTP
	case configKey:
		return s.hasSection
	case configKey + ".sources":
		return s.hasSources
	case configKey + ".skip_methods":
		return s.hasSkipMethods
	default:
		return false
	}
}

func (s stubConfigurer) UnmarshalKey(name string, out any) error {
	if name != configKey {
		return errors.Str("unexpected configuration key")
	}
	if s.err != nil {
		return s.err
	}
	if s.configure != nil {
		s.configure(out.(*Config))
	}
	return nil
}

type stubLogger struct {
	log *slog.Logger
}

func (s stubLogger) NamedLogger(_ string) *slog.Logger {
	if s.log != nil {
		return s.log
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newTestPlugin(t *testing.T, configure func(*Config)) *Plugin {
	t.Helper()
	p := &Plugin{}
	err := p.Init(stubConfigurer{
		hasHTTP:    true,
		hasSection: true,
		configure:  configure,
	}, stubLogger{})
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, p.Stop(t.Context()))
	})
	return p
}

func TestInitDisabledAndErrors(t *testing.T) {
	p := &Plugin{}
	require.Equal(t, PluginName, p.Name())
	require.NoError(t, p.Stop(t.Context()))

	for _, tc := range []struct {
		name         string
		cfg          stubConfigurer
		wantDisabled bool
		wantErr      string
	}{
		{
			name:         "http disabled",
			cfg:          stubConfigurer{},
			wantDisabled: true,
		},
		{
			name:         "http.jwt missing",
			cfg:          stubConfigurer{hasHTTP: true},
			wantDisabled: true,
		},
		{
			name:    "unmarshal error",
			cfg:     stubConfigurer{hasHTTP: true, hasSection: true, err: errors.Str("decode failure")},
			wantErr: "decode failure",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := (&Plugin{}).Init(tc.cfg, stubLogger{})
			require.Error(t, err)
			if tc.wantDisabled {
				require.True(t, errors.Is(errors.Disabled, err))
				return
			}
			require.False(t, errors.Is(errors.Disabled, err))
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestConfigValidationErrors(t *testing.T) {
	dir := t.TempDir()
	rsaPEM := generateRSAKeyPairPEM(t)
	p256PEM := generateECDSAKeyPairPEM(t, elliptic.P256())
	p384PEM := generateECDSAKeyPairPEM(t, elliptic.P384())
	edPEM := generateEd25519KeyPairPEM(t)
	rsaPrivPEM := generateRSAPrivatePEM(t)

	badJSONFile := filepath.Join(dir, "bad.json")
	require.NoError(t, os.WriteFile(badJSONFile, []byte("{bad"), 0o600))
	emptyJWKSFile := filepath.Join(dir, "empty.json")
	require.NoError(t, os.WriteFile(emptyJWKSFile, []byte(`{"keys":[]}`), 0o600))
	encOnlyJWKSFile := filepath.Join(dir, "enc.json")
	encJWK := createJWKSMarshalJSON(t, []jwkEntry{{key: generateRSAPrivateKey(t).Public(), kid: "k1", use: "enc"}})
	require.NoError(t, os.WriteFile(encOnlyJWKSFile, encJWK, 0o600))

	badCAFile := filepath.Join(dir, "badca.pem")
	require.NoError(t, os.WriteFile(badCAFile, []byte("not a cert"), 0o600))

	for _, tc := range []struct {
		name       string
		hasSources bool
		configure  func(*Config)
		wantErr    string
	}{
		{
			name:      "empty algorithms",
			configure: func(c *Config) { c.Secret = "s" },
			wantErr:   "algorithms must not be empty",
		},
		{
			name:      "alg none rejected",
			configure: func(c *Config) { c.Algorithms = []string{"none"}; c.Secret = "s" },
			wantErr:   "not allowed",
		},
		{
			name:      "unsupported algorithm",
			configure: func(c *Config) { c.Algorithms = []string{"RS128"}; c.Secret = "s" },
			wantErr:   "unsupported algorithm",
		},
		{
			name:      "duplicate algorithm",
			configure: func(c *Config) { c.Algorithms = []string{"HS256", "HS256"}; c.Secret = "s" },
			wantErr:   "duplicate algorithm",
		},
		{
			name:      "no key source",
			configure: func(c *Config) { c.Algorithms = []string{"HS256"} },
			wantErr:   "exactly one",
		},
		{
			name:      "multiple key sources",
			configure: func(c *Config) { c.Algorithms = []string{"RS256"}; c.PublicKey = rsaPEM; c.JWKSFile = "a.json" },
			wantErr:   "exactly one",
		},
		{
			name:      "secret_base64 without secret",
			configure: func(c *Config) { c.Algorithms = []string{"RS256"}; c.PublicKey = rsaPEM; c.SecretBase64 = true },
			wantErr:   "secret_base64 requires secret",
		},
		{
			name:      "invalid secret_base64",
			configure: func(c *Config) { c.Algorithms = []string{"HS256"}; c.Secret = "%%%"; c.SecretBase64 = true },
			wantErr:   "decode base64 secret",
		},
		{
			name:      "jwks_timeout without jwks_uri",
			configure: func(c *Config) { c.Algorithms = []string{"HS256"}; c.Secret = "s"; c.JWKSTimeout = time.Second },
			wantErr:   "jwks_* options require jwks_uri",
		},
		{
			name:      "jwks_root_ca without jwks_uri",
			configure: func(c *Config) { c.Algorithms = []string{"HS256"}; c.Secret = "s"; c.JWKSRootCA = badCAFile },
			wantErr:   "jwks_* options require jwks_uri",
		},
		{
			name:      "missing jwks_root_ca file",
			configure: func(c *Config) { c.Algorithms = []string{"RS256"}; c.JWKSURI = "https://auth.example.com/jwks.json"; c.JWKSRootCA = filepath.Join(dir, "missing-ca.pem") },
			wantErr:   "read jwks_root_ca",
		},
		{
			name:      "invalid jwks_root_ca PEM",
			configure: func(c *Config) { c.Algorithms = []string{"RS256"}; c.JWKSURI = "https://auth.example.com/jwks.json"; c.JWKSRootCA = badCAFile },
			wantErr:   "no valid PEM certificates",
		},
		{
			name:      "secret with asymmetric algorithm",
			configure: func(c *Config) { c.Algorithms = []string{"RS256"}; c.Secret = "s" },
			wantErr:   "secret supports only HS256",
		},
		{
			name:      "public_key with symmetric algorithm",
			configure: func(c *Config) { c.Algorithms = []string{"HS256"}; c.PublicKey = rsaPEM },
			wantErr:   "symmetric algorithm",
		},
		{
			name:      "jwks_uri with symmetric algorithm",
			configure: func(c *Config) { c.Algorithms = []string{"HS256"}; c.JWKSURI = "https://auth.example.com/jwks.json" },
			wantErr:   "symmetric algorithm",
		},
		{
			name:      "invalid jwks_uri scheme",
			configure: func(c *Config) { c.Algorithms = []string{"RS256"}; c.JWKSURI = "ftp://auth.example.com/jwks.json" },
			wantErr:   "http or https URL",
		},
		{
			name:      "negative jwks_refresh_interval",
			configure: func(c *Config) { c.Algorithms = []string{"RS256"}; c.JWKSURI = "https://auth.example.com/jwks.json"; c.JWKSRefreshInterval = -time.Second },
			wantErr:   "jwks_refresh_interval must not be negative",
		},
		{
			name:      "negative jwks_timeout",
			configure: func(c *Config) { c.Algorithms = []string{"RS256"}; c.JWKSURI = "https://auth.example.com/jwks.json"; c.JWKSTimeout = -time.Second },
			wantErr:   "jwks_timeout must not be negative",
		},
		{
			name:      "negative jwks_unknown_kid_rate_limit",
			configure: func(c *Config) { c.Algorithms = []string{"RS256"}; c.JWKSURI = "https://auth.example.com/jwks.json"; c.JWKSUnknownKIDRateLimit = -time.Second },
			wantErr:   "jwks_unknown_kid_rate_limit must not be negative",
		},
		{
			name:      "invalid PEM",
			configure: func(c *Config) { c.Algorithms = []string{"RS256"}; c.PublicKey = "not-a-pem" },
			wantErr:   "valid PEM block",
		},
		{
			name:      "private key passed to public_key",
			configure: func(c *Config) { c.Algorithms = []string{"RS256"}; c.PublicKey = rsaPrivPEM },
			wantErr:   "unsupported PEM block type",
		},
		{
			name:      "missing public_key_file",
			configure: func(c *Config) { c.Algorithms = []string{"RS256"}; c.PublicKeyFile = filepath.Join(dir, "missing.pem") },
			wantErr:   "read public_key_file",
		},
		{
			name:      "RSA key with ES256",
			configure: func(c *Config) { c.Algorithms = []string{"ES256"}; c.PublicKey = rsaPEM },
			wantErr:   "RSA public key is incompatible",
		},
		{
			name:      "P256 key with ES384",
			configure: func(c *Config) { c.Algorithms = []string{"ES384"}; c.PublicKey = p256PEM },
			wantErr:   "requires algorithm \"ES256\"",
		},
		{
			name:      "P384 key with ES256",
			configure: func(c *Config) { c.Algorithms = []string{"ES256"}; c.PublicKey = p384PEM },
			wantErr:   "requires algorithm \"ES384\"",
		},
		{
			name:      "Ed25519 key with RS256",
			configure: func(c *Config) { c.Algorithms = []string{"RS256"}; c.PublicKey = edPEM },
			wantErr:   "requires algorithm \"EdDSA\"",
		},
		{
			name:      "missing jwks_file",
			configure: func(c *Config) { c.Algorithms = []string{"RS256"}; c.JWKSFile = filepath.Join(dir, "missing.json") },
			wantErr:   "read jwks_file",
		},
		{
			name:      "malformed jwks_file",
			configure: func(c *Config) { c.Algorithms = []string{"RS256"}; c.JWKSFile = badJSONFile },
			wantErr:   "parse jwks_file",
		},
		{
			name:      "empty keys in jwks_file",
			configure: func(c *Config) { c.Algorithms = []string{"RS256"}; c.JWKSFile = emptyJWKSFile },
			wantErr:   "at least one key",
		},
		{
			name:      "enc-only jwks_file",
			configure: func(c *Config) { c.Algorithms = []string{"RS256"}; c.JWKSFile = encOnlyJWKSFile },
			wantErr:   "no signing keys",
		},
		{
			name:       "explicit empty sources",
			hasSources: true,
			configure:  func(c *Config) { c.Algorithms = []string{"HS256"}; c.Secret = "s"; c.Sources = []Source{} },
			wantErr:    "at least one entry",
		},
		{
			name:       "source with two fields",
			hasSources: true,
			configure:  func(c *Config) { c.Algorithms = []string{"HS256"}; c.Secret = "s"; c.Sources = []Source{{Header: "Authorization", Cookie: "tok"}} },
			wantErr:    "exactly one",
		},
		{
			name:       "source prefix without header",
			hasSources: true,
			configure:  func(c *Config) { c.Algorithms = []string{"HS256"}; c.Secret = "s"; c.Sources = []Source{{Cookie: "tok", Prefix: "Bearer "}} },
			wantErr:    "prefix requires header",
		},
		{
			name:       "source invalid header name",
			hasSources: true,
			configure:  func(c *Config) { c.Algorithms = []string{"HS256"}; c.Secret = "s"; c.Sources = []Source{{Header: "Bad Header"}} },
			wantErr:    "valid HTTP header name",
		},
		{
			name:       "source invalid cookie name",
			hasSources: true,
			configure:  func(c *Config) { c.Algorithms = []string{"HS256"}; c.Secret = "s"; c.Sources = []Source{{Cookie: "bad;cookie"}} },
			wantErr:    "valid cookie name",
		},
		{
			name:       "source invalid query name",
			hasSources: true,
			configure:  func(c *Config) { c.Algorithms = []string{"HS256"}; c.Secret = "s"; c.Sources = []Source{{Query: "bad param"}} },
			wantErr:    "must not contain whitespace",
		},
		{
			name:      "negative leeway",
			configure: func(c *Config) { c.Algorithms = []string{"HS256"}; c.Secret = "s"; c.Leeway = -time.Second },
			wantErr:   "leeway must not be negative",
		},
		{
			name:      "empty issuer entry",
			configure: func(c *Config) { c.Algorithms = []string{"HS256"}; c.Secret = "s"; c.Issuers = []string{" "} },
			wantErr:   "issuers must not contain empty",
		},
		{
			name:      "invalid mode",
			configure: func(c *Config) { c.Algorithms = []string{"HS256"}; c.Secret = "s"; c.Mode = "permissive" },
			wantErr:   "mode must be required or optional",
		},
		{
			name:      "include_paths without leading slash",
			configure: func(c *Config) { c.Algorithms = []string{"HS256"}; c.Secret = "s"; c.IncludePaths = []string{"api/**"} },
			wantErr:   "must start with '/'",
		},
		{
			name:      "invalid skip_paths pattern",
			configure: func(c *Config) { c.Algorithms = []string{"HS256"}; c.Secret = "s"; c.SkipPaths = []string{"/api/["} },
			wantErr:   "is invalid",
		},
		{
			name:      "lowercase skip_methods",
			configure: func(c *Config) { c.Algorithms = []string{"HS256"}; c.Secret = "s"; c.SkipMethods = []string{"get"} },
			wantErr:   "uppercase HTTP method",
		},
		{
			name:      "reserved claims_attribute",
			configure: func(c *Config) { c.Algorithms = []string{"HS256"}; c.Secret = "s"; c.ClaimsAttribute = reservedParsedBodyAttribute },
			wantErr:   "reserved by RoadRunner",
		},
		{
			name:      "uppercase claims_attribute",
			configure: func(c *Config) { c.Algorithms = []string{"HS256"}; c.Secret = "s"; c.ClaimsAttribute = "JwtClaims" },
			wantErr:   "lowercase ASCII",
		},
		{
			name:      "attribute collides with claims_attribute",
			configure: func(c *Config) { c.Algorithms = []string{"HS256"}; c.Secret = "s"; c.Attributes = map[string]string{"jwt_claims": "sub"} },
			wantErr:   "collides with claims_attribute",
		},
		{
			name:      "invalid headers key",
			configure: func(c *Config) { c.Algorithms = []string{"HS256"}; c.Secret = "s"; c.Headers = map[string]string{"Bad Header": "sub"} },
			wantErr:   "valid HTTP header name",
		},
		{
			name:      "duplicate canonical headers",
			configure: func(c *Config) { c.Algorithms = []string{"HS256"}; c.Secret = "s"; c.Headers = map[string]string{"X-Sub": "sub", "x-sub": "email"} },
			wantErr:   "duplicate header name",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := (&Plugin{}).Init(stubConfigurer{
				hasHTTP:    true,
				hasSection: true,
				hasSources: tc.hasSources,
				configure:  tc.configure,
			}, stubLogger{})
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func generateRSAPrivatePEM(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(key),
	}))
}
