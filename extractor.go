package jwt

import (
	stderrors "errors"
	"net/http"
	"strings"
)

var (
	errTokenNotFound  = stderrors.New("token not found")
	errTokenAmbiguous = stderrors.New("ambiguous or empty token")
)

type extractedToken struct {
	raw    string
	source Source
}

func extractToken(r *http.Request, sources []Source) (extractedToken, error) {
	for _, src := range sources {
		tok, ok, err := extractFromSource(r, src)
		if err != nil {
			return extractedToken{}, err
		}
		if ok {
			return tok, nil
		}
	}
	return extractedToken{}, errTokenNotFound
}

func extractFromSource(r *http.Request, src Source) (extractedToken, bool, error) {
	switch {
	case src.Header != "":
		return extractHeaderToken(r, src)
	case src.Cookie != "":
		cookies := r.CookiesNamed(src.Cookie)
		values := make([]string, len(cookies))
		for i, c := range cookies {
			values[i] = c.Value
		}
		return singleToken(values, src)
	case src.Query != "":
		return singleToken(r.URL.Query()[src.Query], src)
	default:
		return extractedToken{}, false, nil
	}
}

func extractHeaderToken(r *http.Request, src Source) (extractedToken, bool, error) {
	values := r.Header.Values(src.Header)
	if src.Prefix == "" {
		return singleToken(values, src)
	}

	var matched []string
	prefixLen := len(src.Prefix)
	for _, v := range values {
		if len(v) >= prefixLen && strings.EqualFold(v[:prefixLen], src.Prefix) {
			matched = append(matched, v[prefixLen:])
		}
	}
	return singleToken(matched, src)
}

func singleToken(values []string, src Source) (extractedToken, bool, error) {
	if len(values) == 0 {
		return extractedToken{}, false, nil
	}
	if len(values) > 1 {
		return extractedToken{}, false, errTokenAmbiguous
	}
	raw := strings.TrimSpace(values[0])
	if raw == "" {
		return extractedToken{}, false, errTokenAmbiguous
	}
	return extractedToken{raw: raw, source: src}, true, nil
}

func stripToken(r *http.Request, tok extractedToken) {
	switch {
	case tok.source.Header != "":
		r.Header.Del(tok.source.Header)
	case tok.source.Cookie != "":
		cookies := r.Cookies()
		r.Header.Del("Cookie")
		for _, c := range cookies {
			if c.Name != tok.source.Cookie {
				r.AddCookie(c)
			}
		}
	case tok.source.Query != "":
		u := r.URL.Clone()
		q := u.Query()
		q.Del(tok.source.Query)
		u.RawQuery = q.Encode()
		if u.RawQuery == "" {
			u.ForceQuery = false
		}
		r.URL = u
	}
}
