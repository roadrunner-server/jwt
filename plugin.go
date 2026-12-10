package jwt

import (
	"context"
	stderrors "errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"path"
	"slices"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/golang-jwt/jwt/v5"
	rrcontext "github.com/roadrunner-server/context"
	"github.com/roadrunner-server/errors"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	jprop "go.opentelemetry.io/contrib/propagators/jaeger"
	"go.opentelemetry.io/otel/propagation"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"
	"go.opentelemetry.io/otel/trace"
)

// Configurer reads plugin configuration from RoadRunner.
type Configurer interface {
	UnmarshalKey(name string, out any) error
	Has(name string) bool
}

// Logger provides named slog loggers from RoadRunner.
type Logger interface {
	NamedLogger(name string) *slog.Logger
}

// Plugin implements RoadRunner's HTTP JWT authentication middleware.
type Plugin struct {
	cfg          Config
	log          *slog.Logger
	keys         *keyProvider
	parser       *jwt.Parser
	metrics      *metrics
	prop         propagation.TextMapPropagator
	stripHeaders []string
	skipMethods  map[string]struct{}
	allowedTypes []string
}

// Init initializes the JWT middleware plugin or disables it when http.jwt is absent.
func (p *Plugin) Init(cfg Configurer, log Logger) error {
	const op = errors.Op("jwt_plugin_init")

	if !cfg.Has("http") || !cfg.Has(configKey) {
		return errors.E(op, errors.Disabled)
	}

	p.cfg = defaultConfig()
	if err := cfg.UnmarshalKey(configKey, &p.cfg); err != nil {
		return errors.E(op, err)
	}

	hasSources := cfg.Has(configKey + ".sources")
	hasSkipMethods := cfg.Has(configKey + ".skip_methods")
	if err := p.cfg.validate(hasSources, hasSkipMethods); err != nil {
		return errors.E(op, err)
	}

	p.log = log.NamedLogger(PluginName)

	kp, err := newKeyProvider(&p.cfg, p.log)
	if err != nil {
		return errors.E(op, err)
	}
	p.keys = kp
	p.parser = buildParser(&p.cfg)
	p.metrics = newMetrics()
	p.prop = propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}, jprop.Jaeger{})
	p.stripHeaders = slices.Sorted(maps.Keys(p.cfg.Headers))
	p.skipMethods = make(map[string]struct{}, len(p.cfg.SkipMethods))
	for _, method := range p.cfg.SkipMethods {
		p.skipMethods[method] = struct{}{}
	}
	p.allowedTypes = make([]string, len(p.cfg.Types))
	for i, typ := range p.cfg.Types {
		p.allowedTypes[i] = strings.ToLower(typ)
	}
	return nil
}

// Name returns the RoadRunner plugin and middleware name.
func (p *Plugin) Name() string {
	return PluginName
}

// Serve satisfies Endure's service lifecycle; JWKS refresh starts in Init so keys are ready before HTTP accepts traffic.
func (p *Plugin) Serve() chan error {
	return make(chan error, 1)
}

// Stop cancels background JWKS refresh goroutines on shutdown.
func (p *Plugin) Stop(_ context.Context) error {
	p.keys.close()
	return nil
}

// Middleware authenticates incoming HTTP requests using configured JWT validation rules.
func (p *Plugin) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stripConfiguredHeaders(r, p.stripHeaders)

		var span trace.Span
		if name, ok := r.Context().Value(rrcontext.OtelTracerNameKey).(string); ok {
			tp := trace.SpanFromContext(r.Context()).TracerProvider()
			ctx, s := tp.Tracer(name, trace.WithSchemaURL(semconv.SchemaURL),
				trace.WithInstrumentationVersion(otelhttp.Version)).
				Start(r.Context(), PluginName, trace.WithSpanKind(trace.SpanKindInternal))
			span = s
			r = r.WithContext(ctx)
		}

		if p.shouldSkipRequest(r) {
			p.metrics.inc(statusSkipped)
			p.finishSpan(span, r)
			next.ServeHTTP(w, r)
			return
		}

		tok, err := extractToken(r, p.cfg.Sources)
		if err != nil {
			if stderrors.Is(err, errTokenNotFound) && p.cfg.Mode == ModeOptional {
				p.metrics.inc(statusAnonymous)
				p.finishSpan(span, r)
				next.ServeHTTP(w, r)
				return
			}
			p.metrics.inc(statusRejected)
			if !stderrors.Is(err, errTokenNotFound) {
				p.log.Debug("failed to extract JWT", "error", err)
			}
			p.finishSpan(span, r)
			writeUnauthorized(w, r, !stderrors.Is(err, errTokenNotFound))
			return
		}

		claims, err := p.verifyToken(r.Context(), tok.raw)
		if err != nil {
			p.metrics.inc(statusRejected)
			p.log.Debug("rejected JWT", "error", err)
			p.finishSpan(span, r)
			writeUnauthorized(w, r, true)
			return
		}

		if p.cfg.StripToken {
			stripToken(r, tok)
		}

		r, err = applyClaims(r, &p.cfg, claims, p.log)
		if err != nil {
			p.metrics.inc(statusRejected)
			p.log.Warn("failed to propagate JWT claims", "error", err)
			p.finishSpan(span, r)
			writeUnauthorized(w, r, true)
			return
		}

		p.metrics.inc(statusValid)
		p.finishSpan(span, r)
		next.ServeHTTP(w, r)
	})
}

func (p *Plugin) finishSpan(span trace.Span, r *http.Request) {
	if span != nil {
		p.prop.Inject(r.Context(), propagation.HeaderCarrier(r.Header))
		span.End()
	}
}

func (p *Plugin) shouldSkipRequest(r *http.Request) bool {
	if _, ok := p.skipMethods[r.Method]; ok {
		return true
	}

	cleanPath := cleanRequestPath(r.URL.Path)
	for _, pattern := range p.cfg.SkipPaths {
		if doublestar.MatchUnvalidated(pattern, cleanPath) {
			return true
		}
	}

	if len(p.cfg.IncludePaths) == 0 {
		return false
	}
	for _, pattern := range p.cfg.IncludePaths {
		if doublestar.MatchUnvalidated(pattern, cleanPath) {
			return false
		}
	}
	return true
}

func cleanRequestPath(rawPath string) string {
	cleaned := path.Clean(rawPath)
	if cleaned == "." {
		return "/"
	}
	return cleaned
}

func buildParser(cfg *Config) *jwt.Parser {
	opts := []jwt.ParserOption{
		jwt.WithValidMethods(cfg.Algorithms),
		jwt.WithJSONNumber(),
		jwt.WithStrictDecoding(),
		jwt.WithLeeway(cfg.Leeway),
	}
	if cfg.RequireExp {
		opts = append(opts, jwt.WithExpirationRequired())
	}
	if cfg.RequireNbf {
		opts = append(opts, jwt.WithNotBeforeRequired())
	}
	if len(cfg.Audiences) > 0 {
		opts = append(opts, jwt.WithAudience(cfg.Audiences...))
	}
	return jwt.NewParser(opts...)
}

func (p *Plugin) verifyToken(ctx context.Context, rawToken string) (jwt.MapClaims, error) {
	claims := jwt.MapClaims{}
	token, err := p.parser.ParseWithClaims(rawToken, claims, p.keys.keyFunc(ctx))
	if err != nil {
		return nil, err
	}

	if len(p.allowedTypes) > 0 {
		typVal, ok := token.Header[jwt.HeaderType].(string)
		if !ok || !slices.Contains(p.allowedTypes, strings.ToLower(typVal)) {
			return nil, errors.Str("invalid token typ header")
		}
	}

	if len(p.cfg.Issuers) > 0 {
		iss, err := claims.GetIssuer()
		if err != nil || iss == "" || !slices.Contains(p.cfg.Issuers, iss) {
			return nil, errors.Str("invalid token issuer")
		}
	}

	if p.cfg.RequireSub {
		sub, err := claims.GetSubject()
		if err != nil || sub == "" {
			return nil, errors.Str("missing token subject")
		}
	}

	return claims, nil
}

func writeUnauthorized(w http.ResponseWriter, r *http.Request, invalid bool) {
	challenge := "Bearer"
	if invalid {
		challenge = `Bearer error="invalid_token"`
	}
	w.Header().Set("WWW-Authenticate", challenge)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Del("Content-Length")
	w.WriteHeader(http.StatusUnauthorized)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, http.StatusText(http.StatusUnauthorized)+"\n")
	}
}
