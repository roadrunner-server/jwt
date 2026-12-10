package jwt

import (
	"context"
	jsonv1 "encoding/json"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/golang-jwt/jwt/v5"
	rrcontext "github.com/roadrunner-server/context"
	"github.com/roadrunner-server/errors"
	"github.com/roadrunner-server/http/v6/attributes"
	"golang.org/x/net/http/httpguts"
)

func stripConfiguredHeaders(r *http.Request, headerNames []string) {
	for _, hdr := range headerNames {
		r.Header.Del(hdr)
	}
}

func applyClaims(r *http.Request, cfg *Config, claims jwt.MapClaims, log *slog.Logger) (*http.Request, error) {
	var err error
	r, err = applyAttributes(r, cfg, claims)
	if err != nil {
		return nil, err
	}
	applyHeaders(r, cfg.Headers, claims, log)
	return r, nil
}

func applyAttributes(r *http.Request, cfg *Config, claims jwt.MapClaims) (*http.Request, error) {
	if cfg.ClaimsAttribute == "" && len(cfg.Attributes) == 0 {
		return r, nil
	}

	_, wasMapString := r.Context().Value(rrcontext.PsrContextKey).(map[string]string)
	r = attributes.Init(r)
	bag := attributes.All(r)
	if bag == nil {
		return nil, errors.Str("unexpected type stored under psr:attributes context key")
	}

	if cfg.ClaimsAttribute != "" {
		raw, err := json.Marshal(claims, json.Deterministic(true))
		if err != nil {
			return nil, fmt.Errorf("marshal claims attribute: %w", err)
		}
		bag[cfg.ClaimsAttribute] = []string{string(raw)}
	}

	for attrName, claimPath := range cfg.Attributes {
		val, ok := lookupClaim(claims, claimPath)
		if !ok {
			continue
		}
		formatted, ok := formatClaimValue(val)
		if !ok {
			continue
		}
		bag[attrName] = []string{formatted}
	}

	// attributes.All returns a copy when context holds map[string]string, so rebind it.
	if wasMapString {
		r = r.WithContext(context.WithValue(r.Context(), rrcontext.PsrContextKey, bag))
	}
	return r, nil
}

func applyHeaders(r *http.Request, headerMap map[string]string, claims jwt.MapClaims, log *slog.Logger) {
	for hdr, claimPath := range headerMap {
		val, ok := lookupClaim(claims, claimPath)
		if !ok {
			continue
		}
		formatted, ok := formatClaimValue(val)
		if !ok {
			continue
		}
		if !httpguts.ValidHeaderFieldValue(formatted) {
			log.Warn("skipping claim header with invalid field value", "header", hdr)
			continue
		}
		r.Header.Set(hdr, formatted)
	}
}

func lookupClaim(claims jwt.MapClaims, claimPath string) (any, bool) {
	if val, ok := claims[claimPath]; ok {
		return val, val != nil
	}

	var current any = map[string]any(claims)
	for segment := range strings.SplitSeq(claimPath, ".") {
		obj, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		next, exists := obj[segment]
		if !exists {
			return nil, false
		}
		current = next
	}
	return current, current != nil
}

func formatClaimValue(val any) (string, bool) {
	if val == nil {
		return "", false
	}
	if scalar, ok := formatScalarValue(val); ok {
		return scalar, true
	}
	if elems, ok := val.([]any); ok {
		if len(elems) == 0 {
			return "", true
		}
		if joined, ok := joinScalarSlice(elems); ok {
			return joined, true
		}
	}
	raw, err := json.Marshal(val, json.Deterministic(true))
	if err != nil {
		return "", false
	}
	return string(raw), true
}

func joinScalarSlice(elems []any) (string, bool) {
	parts := make([]string, 0, len(elems))
	for _, elem := range elems {
		s, ok := formatScalarValue(elem)
		if !ok {
			return "", false
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, ","), true
}

func formatScalarValue(val any) (string, bool) {
	switch v := val.(type) {
	case string:
		return v, true
	case jsonv1.Number:
		return v.String(), true
	case bool:
		return strconv.FormatBool(v), true
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64), true
	default:
		return "", false
	}
}
