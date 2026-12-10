package jwt

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/roadrunner-server/errors"
	"golang.org/x/net/http/httpguts"
)

const (
	// PluginName identifies the JWT HTTP middleware in RoadRunner configuration and logs.
	PluginName = "jwt"
	configKey  = "http." + PluginName

	defaultClaimsAttribute         = "jwt_claims"
	reservedParsedBodyAttribute    = "rr_parsed_body"
	defaultJWKSRefreshInterval     = time.Hour
	defaultJWKSTimeout             = 5 * time.Second
	defaultJWKSUnknownKIDRateLimit = 5 * time.Minute
)

// Mode controls how the middleware handles requests that carry no token.
type Mode string

const (
	// ModeRequired rejects requests that do not include a valid token.
	ModeRequired Mode = "required"
	// ModeOptional allows requests without a token, while rejecting invalid tokens.
	ModeOptional Mode = "optional"
)

// Source defines one location from which the middleware reads a token.
type Source struct {
	Header string `mapstructure:"header"`
	Prefix string `mapstructure:"prefix"`
	Cookie string `mapstructure:"cookie"`
	Query  string `mapstructure:"query"`
}

// Config configures the HTTP JWT authentication middleware under http.jwt.
type Config struct {
	Algorithms              []string          `mapstructure:"algorithms"`
	Secret                  string            `mapstructure:"secret"`
	SecretBase64            bool              `mapstructure:"secret_base64"`
	PublicKey               string            `mapstructure:"public_key"`
	PublicKeyFile           string            `mapstructure:"public_key_file"`
	JWKSFile                string            `mapstructure:"jwks_file"`
	JWKSURI                 string            `mapstructure:"jwks_uri"`
	JWKSRefreshInterval     time.Duration     `mapstructure:"jwks_refresh_interval"`
	JWKSTimeout             time.Duration     `mapstructure:"jwks_timeout"`
	JWKSUnknownKIDRateLimit time.Duration     `mapstructure:"jwks_unknown_kid_rate_limit"`
	JWKSRootCA              string            `mapstructure:"jwks_root_ca"`
	Sources                 []Source          `mapstructure:"sources"`
	StripToken              bool              `mapstructure:"strip_token"`
	Issuers                 []string          `mapstructure:"issuers"`
	Audiences               []string          `mapstructure:"audiences"`
	Types                   []string          `mapstructure:"types"`
	Leeway                  time.Duration     `mapstructure:"leeway"`
	RequireExp              bool              `mapstructure:"require_exp"`
	RequireNbf              bool              `mapstructure:"require_nbf"`
	RequireSub              bool              `mapstructure:"require_sub"`
	Mode                    Mode              `mapstructure:"mode"`
	IncludePaths            []string          `mapstructure:"include_paths"`
	SkipPaths               []string          `mapstructure:"skip_paths"`
	SkipMethods             []string          `mapstructure:"skip_methods"`
	ClaimsAttribute         string            `mapstructure:"claims_attribute"`
	Attributes              map[string]string `mapstructure:"attributes"`
	Headers                 map[string]string `mapstructure:"headers"`
}

func defaultConfig() Config {
	return Config{
		RequireExp:      true,
		Mode:            ModeRequired,
		ClaimsAttribute: defaultClaimsAttribute,
	}
}

func (c *Config) applyDefaults(hasSources, hasSkipMethods bool) {
	if !hasSources && c.Sources == nil {
		c.Sources = []Source{{Header: "Authorization", Prefix: "Bearer "}}
	}
	if !hasSkipMethods && c.SkipMethods == nil {
		c.SkipMethods = []string{http.MethodOptions}
	}
	if c.JWKSURI != "" {
		c.JWKSRefreshInterval = cmp.Or(c.JWKSRefreshInterval, defaultJWKSRefreshInterval)
		c.JWKSTimeout = cmp.Or(c.JWKSTimeout, defaultJWKSTimeout)
		c.JWKSUnknownKIDRateLimit = cmp.Or(c.JWKSUnknownKIDRateLimit, defaultJWKSUnknownKIDRateLimit)
	}
}

func (c *Config) validate(hasSources, hasSkipMethods bool) error {
	if err := validateAlgorithms(c.Algorithms); err != nil {
		return err
	}
	if err := c.validateKeySource(); err != nil {
		return err
	}
	c.applyDefaults(hasSources, hasSkipMethods)

	if err := validateSources(c.Sources); err != nil {
		return err
	}
	if err := c.validateClaimsSettings(); err != nil {
		return err
	}
	if err := c.validateRouteSettings(); err != nil {
		return err
	}
	return c.validatePropagation()
}

func validateAlgorithms(algs []string) error {
	if len(algs) == 0 {
		return errors.Str("algorithms must not be empty")
	}
	seen := make(map[string]struct{}, len(algs))
	for _, alg := range algs {
		if alg == "none" {
			return errors.Str("algorithm \"none\" is not allowed")
		}
		if _, ok := supportedAlgorithms[alg]; !ok {
			return errors.Errorf("unsupported algorithm %q", alg)
		}
		if _, dup := seen[alg]; dup {
			return errors.Errorf("duplicate algorithm %q", alg)
		}
		seen[alg] = struct{}{}
	}
	return nil
}

func (c *Config) validateKeySource() error {
	sources := 0
	for _, set := range []bool{
		c.Secret != "",
		c.PublicKey != "",
		c.PublicKeyFile != "",
		c.JWKSFile != "",
		c.JWKSURI != "",
	} {
		if set {
			sources++
		}
	}
	if sources != 1 {
		return errors.Str("configure exactly one of secret, public_key, public_key_file, jwks_file, or jwks_uri")
	}
	if c.SecretBase64 && c.Secret == "" {
		return errors.Str("secret_base64 requires secret")
	}
	if c.JWKSURI == "" && (c.JWKSRefreshInterval != 0 || c.JWKSTimeout != 0 || c.JWKSUnknownKIDRateLimit != 0 || c.JWKSRootCA != "") {
		return errors.Str("jwks_* options require jwks_uri")
	}
	if c.Secret != "" {
		for _, alg := range c.Algorithms {
			if !isHMACAlgorithm(alg) {
				return errors.Errorf("secret supports only HS256, HS384, or HS512, got %q", alg)
			}
		}
	}
	if c.PublicKey != "" || c.PublicKeyFile != "" {
		for _, alg := range c.Algorithms {
			if isHMACAlgorithm(alg) {
				return errors.Errorf("public key does not allow symmetric algorithm %q", alg)
			}
		}
	}
	if c.JWKSURI != "" {
		if err := c.validateJWKSURI(); err != nil {
			return err
		}
	}
	return nil
}

func (c *Config) validateJWKSURI() error {
	parsed, err := url.Parse(c.JWKSURI)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return errors.Str("jwks_uri must be a valid http or https URL")
	}
	for _, alg := range c.Algorithms {
		if isHMACAlgorithm(alg) {
			return errors.Errorf("jwks_uri does not allow symmetric algorithm %q", alg)
		}
	}
	if c.JWKSRefreshInterval < 0 {
		return errors.Str("jwks_refresh_interval must not be negative")
	}
	if c.JWKSTimeout < 0 {
		return errors.Str("jwks_timeout must not be negative")
	}
	if c.JWKSUnknownKIDRateLimit < 0 {
		return errors.Str("jwks_unknown_kid_rate_limit must not be negative")
	}
	return nil
}

func validateSources(sources []Source) error {
	if len(sources) == 0 {
		return errors.Str("sources must contain at least one entry")
	}
	for i := range sources {
		src := &sources[i]
		kindCount := 0
		for _, set := range []bool{src.Header != "", src.Cookie != "", src.Query != ""} {
			if set {
				kindCount++
			}
		}
		if kindCount != 1 {
			return errors.Errorf("sources[%d] must set exactly one of header, cookie, or query", i)
		}
		if src.Prefix != "" && src.Header == "" {
			return errors.Errorf("sources[%d].prefix requires header", i)
		}
		if src.Header != "" {
			if !httpguts.ValidHeaderFieldName(src.Header) {
				return errors.Errorf("sources[%d].header %q is not a valid HTTP header name", i, src.Header)
			}
			src.Header = http.CanonicalHeaderKey(src.Header)
		}
		if src.Cookie != "" && !httpguts.ValidHeaderFieldName(src.Cookie) {
			return errors.Errorf("sources[%d].cookie %q is not a valid cookie name", i, src.Cookie)
		}
		if src.Query != "" && strings.ContainsAny(src.Query, " \t\r\n") {
			return errors.Errorf("sources[%d].query %q must not contain whitespace", i, src.Query)
		}
	}
	return nil
}

func (c *Config) validateClaimsSettings() error {
	if c.Leeway < 0 {
		return errors.Str("leeway must not be negative")
	}
	for _, iss := range c.Issuers {
		if strings.TrimSpace(iss) == "" {
			return errors.Str("issuers must not contain empty values")
		}
	}
	for _, aud := range c.Audiences {
		if strings.TrimSpace(aud) == "" {
			return errors.Str("audiences must not contain empty values")
		}
	}
	for _, typ := range c.Types {
		if strings.TrimSpace(typ) == "" {
			return errors.Str("types must not contain empty values")
		}
	}
	return nil
}

func (c *Config) validateRouteSettings() error {
	switch c.Mode {
	case ModeRequired, ModeOptional:
	default:
		return errors.Str("mode must be required or optional")
	}
	for _, pattern := range c.IncludePaths {
		if err := validatePathPattern("include_paths", pattern); err != nil {
			return err
		}
	}
	for _, pattern := range c.SkipPaths {
		if err := validatePathPattern("skip_paths", pattern); err != nil {
			return err
		}
	}
	for _, method := range c.SkipMethods {
		if method == "" || method != strings.ToUpper(method) || !httpguts.ValidHeaderFieldName(method) {
			return errors.Errorf("skip_methods entry %q must be a non-empty uppercase HTTP method", method)
		}
	}
	return nil
}

func validatePathPattern(field, pattern string) error {
	if pattern == "" || pattern[0] != '/' {
		return errors.Errorf("%s pattern %q must start with '/'", field, pattern)
	}
	if !doublestar.ValidatePattern(pattern) {
		return errors.Errorf("%s pattern %q is invalid", field, pattern)
	}
	return nil
}

func (c *Config) validatePropagation() error {
	if c.ClaimsAttribute != "" {
		if err := validateAttributeName("claims_attribute", c.ClaimsAttribute); err != nil {
			return err
		}
	}
	for attrName, claimPath := range c.Attributes {
		if err := validateAttributeName("attributes key", attrName); err != nil {
			return err
		}
		if c.ClaimsAttribute != "" && attrName == c.ClaimsAttribute {
			return errors.Errorf("attributes key %q collides with claims_attribute", attrName)
		}
		if strings.TrimSpace(claimPath) == "" {
			return errors.Errorf("attributes[%q] claim path must not be empty", attrName)
		}
	}
	normalizedHeaders := make(map[string]string, len(c.Headers))
	for hdr, claimPath := range c.Headers {
		if !httpguts.ValidHeaderFieldName(hdr) {
			return errors.Errorf("headers key %q is not a valid HTTP header name", hdr)
		}
		if strings.TrimSpace(claimPath) == "" {
			return errors.Errorf("headers[%q] claim path must not be empty", hdr)
		}
		canonical := http.CanonicalHeaderKey(hdr)
		if _, dup := normalizedHeaders[canonical]; dup {
			return errors.Errorf("duplicate header name %q after canonicalization", canonical)
		}
		normalizedHeaders[canonical] = claimPath
	}
	c.Headers = normalizedHeaders
	return nil
}

func validateAttributeName(label, name string) error {
	if name == reservedParsedBodyAttribute {
		return errors.Errorf("%s %q is reserved by RoadRunner", label, name)
	}
	if name == "" {
		return errors.Errorf("%s must not be empty", label)
	}
	for i := range len(name) {
		b := name[i]
		isLower := b >= 'a' && b <= 'z'
		isDigit := b >= '0' && b <= '9'
		isPunct := b == '_' || b == '.' || b == '-'
		if !isLower && !isDigit && !isPunct {
			return errors.Errorf("%s %q must use only lowercase ASCII letters, digits, '_', '.', or '-'", label, name)
		}
	}
	return nil
}

var supportedAlgorithms = map[string]struct{}{
	"HS256": {}, "HS384": {}, "HS512": {},
	"RS256": {}, "RS384": {}, "RS512": {},
	"PS256": {}, "PS384": {}, "PS512": {},
	"ES256": {}, "ES384": {}, "ES512": {},
	"EdDSA": {},
}

func isHMACAlgorithm(alg string) bool {
	return alg == "HS256" || alg == "HS384" || alg == "HS512"
}

func hasHMACAlgorithm(algs []string) bool {
	return slices.ContainsFunc(algs, isHMACAlgorithm)
}
