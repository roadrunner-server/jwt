# Changelog

## [6.0.2](https://github.com/roadrunner-server/jwt/compare/v6.0.1...v6.0.2) (2026-12-29)


### Miscellaneous Chores

* **deps:** update http to v6.2.4 ([9967dbd](https://github.com/roadrunner-server/jwt/commit/9967dbdf133b1c26d89efd6ff4f528ec6c40a9b25cd3a246fb21fd5dbaa9b918))

## 6.0.1 (2026-12-10)

### 🎯 Core

- 🐛 **OpenTelemetry schema alignment**: Update the `semconv` import in `plugin.go` to `go.opentelemetry.io/otel/semconv/v1.45.0` to match `roadrunner-server/otel` `v6.0.1` and prevent resource schema conflicts. See [PR #2](https://github.com/roadrunner-server/jwt/pull/2).
- 📦 **Dependencies**: Update `github.com/roadrunner-server/http/v6` to `v6.2.2` (`github.com/roadrunner-server/goridge/v4` `v4.0.2`). See [PR #2](https://github.com/roadrunner-server/jwt/pull/2).
