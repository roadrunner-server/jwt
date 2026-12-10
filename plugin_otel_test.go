package jwt

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	rrcontext "github.com/roadrunner-server/context"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

func TestMiddlewareTracing(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	t.Cleanup(func() { require.NoError(t, tp.Shutdown(context.Background())) })

	ctx, parent := tp.Tracer("test").Start(t.Context(), "parent")
	defer parent.End()
	ctx = context.WithValue(ctx, rrcontext.OtelTracerNameKey, "test-tracer")

	const secret = "otel-test-secret"
	p := newTestPlugin(t, func(c *Config) {
		c.Algorithms = []string{"HS256"}
		c.Secret = secret
	})

	calls := 0
	h := p.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		spans := exporter.GetSpans()
		require.Len(t, spans, 1)
		require.Equal(t, spans[0].SpanContext, trace.SpanContextFromContext(r.Context()))
		extracted := (propagation.TraceContext{}).Extract(t.Context(), propagation.HeaderCarrier(r.Header))
		require.Equal(t, spans[0].SpanContext.TraceID(), trace.SpanContextFromContext(extracted).TraceID())
		require.Equal(t, spans[0].SpanContext.SpanID(), trace.SpanContextFromContext(extracted).SpanID())
		w.WriteHeader(http.StatusNoContent)
	}))

	validTok := signToken(t, jwt.SigningMethodHS256, []byte(secret), nil, jwt.MapClaims{
		"sub": "user-1",
		"exp": time.Now().Add(time.Minute).Unix(),
	})

	reqValid := httptest.NewRequestWithContext(ctx, http.MethodGet, "/items", nil)
	reqValid.Header.Set("Authorization", "Bearer "+validTok)
	wValid := httptest.NewRecorder()
	h.ServeHTTP(wValid, reqValid)
	require.Equal(t, http.StatusNoContent, wValid.Code)

	reqRejected := httptest.NewRequestWithContext(ctx, http.MethodGet, "/items", nil)
	wRejected := httptest.NewRecorder()
	h.ServeHTTP(wRejected, reqRejected)
	require.Equal(t, http.StatusUnauthorized, wRejected.Code)

	require.Equal(t, 1, calls)
	spans := exporter.GetSpans()
	require.Len(t, spans, 2)
	for _, span := range spans {
		require.Equal(t, PluginName, span.Name)
		require.Equal(t, trace.SpanKindInternal, span.SpanKind)
		require.Equal(t, parent.SpanContext(), span.Parent)
		require.False(t, span.EndTime.IsZero())
	}
}
