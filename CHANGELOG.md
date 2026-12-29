# Changelog

## 6.0.2 (2026-12-29)

### 🎯 Core

- 📦 **Dependencies**: Update `github.com/roadrunner-server/http/v6` to `v6.2.4`, `github.com/MicahParks/jwkset` to `v0.13.0`, `github.com/bmatcuk/doublestar/v4` to `v4.10.9`, `github.com/prometheus/common` to `v0.75.0`, and `github.com/pandatix/go-abnf` to `v0.6.0`, and set the Go toolchain to `go1.27.5`. See [commit `9967dbd`](https://github.com/roadrunner-server/jwt/commit/9967dbdf133b1c26d89efd6ff4f528ec6c40a9b25cd3a246fb21fd5dbaa9b918).
- 🔧 **CI**: Bump `actions/create-github-app-token` to `3.5.0` and `googleapis/release-please-action` to `5.0.4`. See [PR #9](https://github.com/roadrunner-server/jwt/pull/9) and [PR #7](https://github.com/roadrunner-server/jwt/pull/7).

## 6.0.1 (2026-12-10)

### 🎯 Core

- 🐛 **OpenTelemetry schema alignment**: Update the `semconv` import in `plugin.go` to `go.opentelemetry.io/otel/semconv/v1.45.0` to match `roadrunner-server/otel` `v6.0.1` and prevent resource schema conflicts. See [PR #2](https://github.com/roadrunner-server/jwt/pull/2).
- 📦 **Dependencies**: Update `github.com/roadrunner-server/http/v6` to `v6.2.2` (`github.com/roadrunner-server/goridge/v4` `v4.0.2`). See [PR #2](https://github.com/roadrunner-server/jwt/pull/2).
