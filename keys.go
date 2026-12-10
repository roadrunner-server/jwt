package jwt

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json/v2"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/MicahParks/jwkset"
	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
	"github.com/roadrunner-server/errors"
	"golang.org/x/time/rate"
)

type keyProvider struct {
	staticKey any
	kf        keyfunc.Keyfunc
	cancel    context.CancelFunc
}

func newKeyProvider(cfg *Config, log *slog.Logger) (*keyProvider, error) {
	switch {
	case cfg.Secret != "":
		return newSecretProvider(cfg.Secret, cfg.SecretBase64)
	case cfg.PublicKey != "":
		return newPEMKeyProvider([]byte(cfg.PublicKey), cfg.Algorithms)
	case cfg.PublicKeyFile != "":
		raw, err := os.ReadFile(cfg.PublicKeyFile)
		if err != nil {
			return nil, fmt.Errorf("read public_key_file: %w", err)
		}
		return newPEMKeyProvider(raw, cfg.Algorithms)
	case cfg.JWKSFile != "":
		return newJWKSFileProvider(cfg.JWKSFile, cfg.Algorithms)
	default:
		return newJWKSURIProvider(cfg, log)
	}
}

func (kp *keyProvider) keyFunc(ctx context.Context) jwt.Keyfunc {
	if kp.kf != nil {
		return kp.kf.KeyfuncCtx(ctx)
	}
	return func(_ *jwt.Token) (any, error) {
		return kp.staticKey, nil
	}
}

func (kp *keyProvider) close() {
	if kp != nil && kp.cancel != nil {
		kp.cancel()
	}
}

func newSecretProvider(secret string, isBase64 bool) (*keyProvider, error) {
	if !isBase64 {
		return &keyProvider{staticKey: []byte(secret)}, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(secret)
	if err != nil {
		return nil, fmt.Errorf("decode base64 secret: %w", err)
	}
	if len(decoded) == 0 {
		return nil, errors.Str("decoded base64 secret must not be empty")
	}
	return &keyProvider{staticKey: decoded}, nil
}

func newPEMKeyProvider(pemBytes []byte, algs []string) (*keyProvider, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.Str("public key must contain a valid PEM block")
	}

	var pub any
	var err error
	switch block.Type {
	case "PUBLIC KEY":
		pub, err = x509.ParsePKIXPublicKey(block.Bytes)
	case "RSA PUBLIC KEY":
		pub, err = x509.ParsePKCS1PublicKey(block.Bytes)
	case "CERTIFICATE":
		var cert *x509.Certificate
		cert, err = x509.ParseCertificate(block.Bytes)
		if err == nil {
			pub = cert.PublicKey
		}
	default:
		return nil, errors.Errorf("unsupported PEM block type %q", block.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	if err := validatePublicKeyAlgorithms(pub, algs); err != nil {
		return nil, err
	}
	return &keyProvider{staticKey: pub}, nil
}

func validatePublicKeyAlgorithms(pub any, algs []string) error {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		for _, alg := range algs {
			if !strings.HasPrefix(alg, "RS") && !strings.HasPrefix(alg, "PS") {
				return errors.Errorf("RSA public key is incompatible with algorithm %q", alg)
			}
		}
	case *ecdsa.PublicKey:
		expectedAlg, err := ecdsaAlgorithmForCurve(k.Curve)
		if err != nil {
			return err
		}
		for _, alg := range algs {
			if alg != expectedAlg {
				return errors.Errorf("ECDSA %s key requires algorithm %q, got %q", k.Curve.Params().Name, expectedAlg, alg)
			}
		}
	case ed25519.PublicKey:
		for _, alg := range algs {
			if alg != "EdDSA" {
				return errors.Errorf("Ed25519 public key requires algorithm \"EdDSA\", got %q", alg)
			}
		}
	default:
		return errors.Errorf("unsupported public key type %T", pub)
	}
	return nil
}

func ecdsaAlgorithmForCurve(curve elliptic.Curve) (string, error) {
	switch curve {
	case elliptic.P256():
		return "ES256", nil
	case elliptic.P384():
		return "ES384", nil
	case elliptic.P521():
		return "ES512", nil
	default:
		return "", errors.Errorf("unsupported ECDSA curve %q", curve.Params().Name)
	}
}

func newJWKSFileProvider(path string, algs []string) (*keyProvider, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read jwks_file: %w", err)
	}
	var jwks jwkset.JWKSMarshal
	if err := json.Unmarshal(raw, &jwks); err != nil {
		return nil, fmt.Errorf("parse jwks_file: %w", err)
	}
	if len(jwks.Keys) == 0 {
		return nil, errors.Str("jwks_file must contain at least one key")
	}

	mem := jwkset.NewMemoryStorage()
	marshalOpts := jwkset.JWKMarshalOptions{
		Private: hasHMACAlgorithm(algs),
	}
	signingKeys := 0
	for i, key := range jwks.Keys {
		jwk, err := jwkset.NewJWKFromMarshal(key, marshalOpts, jwkset.JWKValidateOptions{})
		if err != nil {
			return nil, fmt.Errorf("parse jwks_file key[%d]: %w", i, err)
		}
		if err := mem.KeyWrite(context.Background(), jwk); err != nil {
			return nil, fmt.Errorf("store jwks_file key[%d]: %w", i, err)
		}
		use := jwk.Marshal().USE
		if use == "" || use == jwkset.UseSig {
			signingKeys++
		}
	}
	if signingKeys == 0 {
		return nil, errors.Str("jwks_file contains no signing keys")
	}

	kf, err := keyfunc.New(keyfunc.Options{
		Storage:      mem,
		UseWhitelist: []jwkset.USE{jwkset.UseSig, ""},
	})
	if err != nil {
		return nil, fmt.Errorf("create jwks_file keyfunc: %w", err)
	}
	return &keyProvider{kf: kf}, nil
}

func newJWKSURIProvider(cfg *Config, log *slog.Logger) (*keyProvider, error) {
	parsed, err := url.Parse(cfg.JWKSURI)
	if err == nil && parsed.Scheme == "http" && !isLoopbackHost(parsed.Hostname()) {
		log.Warn("using insecure HTTP scheme for jwks_uri", "host", parsed.Host)
	}

	client, err := buildJWKSHTTPClient(cfg)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	storage, err := jwkset.NewStorageFromHTTP(cfg.JWKSURI, jwkset.HTTPClientStorageOptions{
		Client:                    client,
		Ctx:                       ctx,
		HTTPTimeout:               cfg.JWKSTimeout,
		NoErrorReturnFirstHTTPReq: false,
		RefreshInterval:           cfg.JWKSRefreshInterval,
		RefreshErrorHandler: func(_ context.Context, refreshErr error) {
			log.Warn("failed to refresh remote JWK set", "error", refreshErr)
		},
	})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("fetch initial jwks_uri: %w", err)
	}

	httpClientStorage, err := jwkset.NewHTTPClient(jwkset.HTTPClientOptions{
		HTTPURLs:          map[string]jwkset.Storage{cfg.JWKSURI: storage},
		RateLimitWaitMax:  cfg.JWKSTimeout,
		RefreshUnknownKID: rate.NewLimiter(rate.Every(cfg.JWKSUnknownKIDRateLimit), 1),
	})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("create jwks HTTP client storage: %w", err)
	}

	kf, err := keyfunc.New(keyfunc.Options{
		Ctx:          ctx,
		Storage:      httpClientStorage,
		UseWhitelist: []jwkset.USE{jwkset.UseSig, ""},
	})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("create jwks_uri keyfunc: %w", err)
	}

	return &keyProvider{kf: kf, cancel: cancel}, nil
}

func buildJWKSHTTPClient(cfg *Config) (*http.Client, error) {
	client := &http.Client{Timeout: cfg.JWKSTimeout}
	if cfg.JWKSRootCA == "" {
		return client, nil
	}

	pemData, err := os.ReadFile(cfg.JWKSRootCA)
	if err != nil {
		return nil, fmt.Errorf("read jwks_root_ca: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemData) {
		return nil, errors.Str("jwks_root_ca contains no valid PEM certificates")
	}
	client.Transport = &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    pool,
		},
	}
	return client, nil
}

func isLoopbackHost(host string) bool {
	return strings.EqualFold(host, "localhost") || host == "127.0.0.1" || host == "::1"
}
