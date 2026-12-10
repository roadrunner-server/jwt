# RoadRunner HTTP JWT Middleware

The `jwt` plugin validates JSON Web Tokens (JWT) on incoming HTTP requests before they reach downstream middlewares or PHP workers. It supports static symmetric keys, static asymmetric PEM keys, local JWK Set files, and remote JWKS endpoints with automatic background refresh and rate-limited unknown `kid` lookup.

## Configuration

Enable `jwt` in `http.middleware` and configure the `http.jwt` section in `.rr.yaml`.

```yaml
version: "3"

http:
  address: 127.0.0.1:8080
  middleware: ["proxy_ip_parser", "headers", "jwt", "rate_limiter", "gzip"]
  jwt:
    # Required explicit JWS algorithm allow-list ("none" is always rejected).
    # Supported: HS256, HS384, HS512, RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384, ES512, EdDSA
    algorithms: ["RS256"]

    # Configure exactly one key source:
    # secret: "${JWT_SECRET}"
    # secret_base64: false
    # public_key: "${JWT_PUBLIC_KEY}"
    # public_key_file: "/etc/rr/jwt.pem"
    # jwks_file: "/etc/rr/jwks.json"
    jwks_uri: "https://auth.example.com/.well-known/jwks.json"

    # Remote JWKS options (valid only when jwks_uri is set).
    jwks_refresh_interval: 1h
    jwks_timeout: 5s
    jwks_unknown_kid_rate_limit: 5m
    # jwks_root_ca: "/etc/ssl/idp-ca.pem"

    # Ordered token extraction sources. Defaults to Authorization: Bearer <token>.
    sources:
      - header: "Authorization"
        prefix: "Bearer "
      # - cookie: "access_token"
      # - query: "token"

    # Remove the accepted credential from the request before calling downstream handlers.
    strip_token: false

    # Standard claim validation.
    issuers: ["https://auth.example.com"]
    audiences: ["https://api.example.com"]
    types: ["at+jwt", "JWT"]
    leeway: 30s
    require_exp: true
    require_nbf: false
    require_sub: false

    # Route scoping and requirement mode.
    mode: required # required | optional
    include_paths: ["/api/**"]
    skip_paths: ["/api/health", "/api/login"]
    skip_methods: ["OPTIONS"]

    # Claim propagation.
    claims_attribute: "jwt_claims"
    attributes:
      jwt_sub: "sub"
      jwt_role: "realm_access.role"
    # headers:
    #   X-Auth-Sub: "sub"
```

## Key Sources

Configure exactly one of `secret`, `public_key`, `public_key_file`, `jwks_file`, or `jwks_uri`.

- `secret`: Shared HMAC secret for `HS256`, `HS384`, or `HS512`. Set `secret_base64: true` when you provide a standard Base64 encoded secret.
- `public_key` and `public_key_file`: Inline PEM or file path containing a `PUBLIC KEY`, `RSA PUBLIC KEY`, or X.509 `CERTIFICATE` block for `RS*`, `PS*`, `ES*`, or `EdDSA`. Key types and ECDSA curves must match `algorithms`.
- `jwks_file`: Local RFC 7517 JWK Set JSON file supporting multiple keys and `kid` rotation.
- `jwks_uri`: Remote HTTP or HTTPS JWK Set endpoint. RoadRunner fetches the initial key set during startup and fails startup when the initial fetch fails. Use asymmetric algorithms only (`HS*` fails validation). Set `jwks_root_ca` to trust a custom CA bundle on private HTTPS endpoints.

## Token Extraction and Security

- The middleware checks `sources` in configuration order. When a source contains a malformed or ambiguous credential, the middleware returns `401 Unauthorized` and does not try later sources.
- For an explicit `header` source without `prefix`, the middleware reads the raw trimmed header value.
- Query parameter tokens can appear in reverse-proxy logs and `Referer` headers. Prefer `Authorization` headers when possible.
- When you enable `cookie` extraction for browser requests, add CSRF protection (`SameSite` cookies, origin checks, or anti-CSRF tokens) on state-changing routes.
- When you set `strip_token: true`, the middleware removes the accepted header, cookie, or query parameter from the forwarded request.

## Route Scoping and Modes

- `skip_methods` defaults to `["OPTIONS"]` so CORS preflight requests pass when `headers` middleware runs before `jwt`. Set `skip_methods: []` to authenticate every method.
- `include_paths` and `skip_paths` accept `doublestar` glob patterns starting with `/` and match against cleaned request paths (`path.Clean`). `skip_paths` takes precedence over `include_paths`.
- `mode: required` rejects requests without a token using `401 Unauthorized` and `WWW-Authenticate: Bearer`.
- `mode: optional` allows requests without a token through without setting JWT attributes, while still rejecting invalid or expired tokens with `401 Unauthorized` and `WWW-Authenticate: Bearer error="invalid_token"`.

## Claim Propagation to PHP and Middleware

By default, the middleware stores the full verified claims JSON payload in the PSR-7 `jwt_claims` request attribute and maps selected claim paths into additional PSR-7 attributes. PSR-7 attributes travel through Go request context and Protobuf, so HTTP clients cannot inject or spoof them.

```php
<?php

$claimsJson = $request->getAttribute('jwt_claims');
$claims = is_string($claimsJson) ? json_decode($claimsJson, true, 512, JSON_THROW_ON_ERROR) : null;
$sub = $request->getAttribute('jwt_sub');
```

- PHP receives one string value per attribute (`\array_shift` in `spiral/roadrunner-http`). Claim paths check top-level keys first (such as URL claim names) and then walk dot-separated nested objects.
- Because RoadRunner's YAML loader lowercases map keys, write `attributes` keys in lowercase (`^[a-z0-9_.-]+$`). RoadRunner reserves `rr_parsed_body`, so the plugin rejects that attribute name.
- When you configure `headers`, the middleware deletes all configured header names on every incoming request (including skipped and optional routes) before verifying tokens or writing verified claim headers. This prevents header spoofing and lets downstream middlewares such as `rate_limiter` (`key: header`) use verified claims.

## Metrics and Tracing

- Prometheus metric exported via `metrics` plugin: `rr_http_jwt_requests_total` with label `status` (`valid`, `skipped`, `anonymous`, `rejected`).
- OpenTelemetry: creates an internal child span named `jwt` and injects trace headers when `otel` runs earlier in `http.middleware`.
