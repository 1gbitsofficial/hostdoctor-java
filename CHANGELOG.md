# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-08-11

First release.

### Added

- `HostDoctor.check()` — full health check for a URL, host, IP or `host:port` target,
  running network, TCP, TLS, HTTP, redirect, security-header and performance probes.
- Individual engines: `http()`, `tls()`, `port()`, `ports()`, `network()`, `redirects()`
  and `security()`, each returning the same `Report`.
- Normalized report schema (version `1.0`) shared with the other HostDoctor language
  implementations, with `toJson()` output.
- Sixteen stable, machine-readable issue codes across three severities.
- Health score from 0 to 100 with per-category weights, capped deductions, and four status
  bands; weights and per-code deductions are configurable.
- Safe mode (on by default): refuses loopback, link-local, private, CGNAT, multicast and
  reserved targets, validates resolved DNS answers as well as hostnames, re-validates every
  redirect hop, and pins the vetted IP to the connection to prevent DNS rebinding.
- Credential redaction for `Authorization`, `Cookie`, `Set-Cookie` and similar headers.
- Response body read cap (1 MB by default).
- Timeout-only retry policy: transient timeouts are retried, deterministic failures are not.
- CLI with the eight commands, `--json` output, and DevOps exit codes
  (0 healthy, 1 warning, 2 degraded/critical, 3 error).
- Vendored `spec/` contract (`report.schema.json`, `issues.json`, `scoring.json`) asserted by
  `SpecConformanceTest`, keeping this SDK aligned with the other language implementations.

### Notes

- Java 17 baseline, zero runtime dependencies.
- DNS A and AAAA records are queried directly rather than through `InetAddress`, which hides
  AAAA records on hosts without IPv6 connectivity. When the AAAA query cannot be answered,
  no claim about IPv6 is made instead of reporting a record as absent.
