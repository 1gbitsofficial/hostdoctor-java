# HostDoctor

**Health checks for hosts, servers and web services.**

HTTP • TLS • TCP • Network • Performance • Security headers

```
$ hostdoctor check https://example.com

HostDoctor

Target       https://example.com
Time         2026-08-11T11:50:10Z (1604 ms)

Network      ✓  IPv4 188.114.99.0, 188.114.98.0 | IPv6 available
TCP :443     ✓  open (109.1 ms)
TLS          ✓  TLSv1.3 | valid | 77 days remaining | SSL Corporation
HTTP         ✓  200 | HTTP/1.1 | 486 ms
Security     ⚠  0/6 headers present (score 0) | missing: strict-transport-security, ...
Timing       DNS 0 ms | TCP 107 ms | TLS 127 ms | TTFB 482 ms | Total 486 ms

Score: 90/100
Status: Healthy
```

HostDoctor is a **library first**, not a monitoring service. It runs the checks right now,
in your process, and hands back a structured result. What you do with that result — gate a
deploy, mark a freshly provisioned VPS as ready, answer a support ticket — is up to you.

Zero runtime dependencies. Java 17+.

---

## Install

```xml
<dependency>
    <groupId>com.1gbits</groupId>
    <artifactId>hostdoctor</artifactId>
    <version>1.0.0</version>
</dependency>
```

Gradle:

```groovy
implementation 'com.1gbits:hostdoctor:1.0.0'
```

## Use

```java
HostDoctor doctor = new HostDoctor();

Report report = doctor.check("https://example.com");

report.score();          // 90
report.status();         // HealthStatus.HEALTHY
report.hasIssue(IssueCode.TLS_EXPIRING_SOON);
System.out.println(report.toJson());
```

Anything a developer might hand it works as a target:

```java
doctor.check("https://api.example.com/health");   // URL
doctor.check("example.com");                      // bare host
doctor.check("192.0.2.10");                       // IP
doctor.check("192.0.2.10:22");                    // host:port
```

### Individual checks

Each engine is also callable on its own, and each returns the same `Report` shape:

```java
doctor.http("https://example.com");        // status, redirects, timing
doctor.tls("example.com", 443);            // certificate validity and expiry
doctor.port("192.0.2.10", 22);             // single TCP port
doctor.ports("192.0.2.10", List.of(22, 80, 443, 3306));
doctor.network("example.com");             // IPv4/IPv6 resolution
doctor.redirects("http://example.com");    // the full redirect chain
doctor.security("https://example.com");    // security response headers
```

### Options

Options are immutable and built once:

```java
HostDoctor doctor = new HostDoctor(Options.builder()
    .timeout(Duration.ofSeconds(10))
    .connectTimeout(Duration.ofSeconds(3))
    .retries(2)
    .expectedStatus(200, 204)
    .header("Authorization", "Bearer " + token)
    .build());
```

Or overridden for a single call:

```java
doctor.http(url, o -> o.expectedStatus(200).timeout(Duration.ofSeconds(2)));
```

| Option | Default | What it does |
| --- | --- | --- |
| `timeout` | 5s | Whole-request deadline |
| `connectTimeout` | 5s | TCP connect deadline |
| `retries` | 0 | Extra attempts **after a timeout only** |
| `safeMode` | `true` | The SSRF guard — see below |
| `maxRedirects` | 10 | Redirect hop limit |
| `maxBodyBytes` | 1 MB | Response body read cap |
| `tlsExpiryWarningDays` | 14 | When a certificate starts warning |
| `slowResponseMs` | 2000 | When a response counts as slow |
| `expectedStatus` | *(none)* | Accepted status codes; default is any non-error |
| `headers` | *(none)* | Extra request headers |
| `method` | `GET` | `GET` or `HEAD` |
| `verifyTls` | `true` | Verify the chain on HTTP requests |
| `ports` | `80, 443` | Ports probed for a bare-host target |
| `caFile` | *(JVM store)* | PEM bundle to trust instead |

Retries are deliberately narrow: a timeout may be transient, an invalid certificate never is.

## The report

Every check — full or individual — returns the same envelope. This schema is shared by all
HostDoctor implementations, so a report produced in Java is interchangeable with one from any
other language port.

The contract lives in [`spec/`](spec/) — `report.schema.json`, `issues.json` and
`scoring.json`, copied verbatim from the reference package. `SpecConformanceTest` asserts
this SDK against those files (codes, categories, weights, deductions, thresholds and the
required report keys), so the ports cannot drift apart. If the contract changes, copy the
files again and let the test say what broke.

```json
{
  "version": "1.0",
  "target": { "input": "https://example.com", "type": "url", "host": "example.com", "scheme": "https", "port": null },
  "status": "healthy",
  "score": 90,
  "started_at": "2026-08-11T11:50:10Z",
  "duration_ms": 1604,
  "checks": {
    "network": { "ipv4": ["188.114.99.0"], "ipv6": ["2a06:98c1:3123::"], "ipv6_available": true },
    "tcp": { "ports": { "443": { "status": "open", "connect_time_ms": 109.1 } } },
    "tls": {
      "enabled": true, "valid": true, "protocol": "TLSv1.3",
      "certificate": { "issuer": "SSL Corporation", "days_remaining": 77, "valid_until": "2026-10-27T23:59:59Z" }
    },
    "http": { "status_code": 200, "response_time_ms": 486.0, "final_url": "https://example.com/" },
    "security": { "score": 0, "headers": { "content_security_policy": { "present": false } } },
    "performance": { "dns_ms": 0.6, "tcp_connect_ms": 107.0, "tls_handshake_ms": 127.4, "ttfb_ms": 482.1 }
  },
  "issues": [
    { "code": "SECURITY_HEADER_MISSING", "severity": "warning", "message": "Content-Security-Policy header is missing.", "check": "security" }
  ],
  "metadata": { "engine": "hostdoctor-java", "engine_version": "1.0.0", "safe_mode": true }
}
```

### Issue codes

Codes are the stable contract; messages are for humans and may be reworded.

```java
if (report.hasIssue(IssueCode.TLS_EXPIRING_SOON)) {
    alerts.send("Certificate expiring for " + report.target().host());
}
```

`DNS_RESOLUTION_FAILED` · `CONNECTION_TIMEOUT` · `CONNECTION_REFUSED` · `HTTP_UNREACHABLE` ·
`HTTP_UNEXPECTED_STATUS` · `HTTP_TOO_SLOW` · `REDIRECT_LOOP` · `TOO_MANY_REDIRECTS` ·
`REDIRECT_BLOCKED` · `TLS_UNAVAILABLE` · `TLS_INVALID` · `TLS_EXPIRED` · `TLS_EXPIRING_SOON` ·
`TLS_HOSTNAME_MISMATCH` · `IPV6_UNAVAILABLE` · `SECURITY_HEADER_MISSING`

Every issue carries one of three severities: `info`, `warning`, `critical`.

### Health score

Each issue deducts points from a category, and **deductions are capped at the category's
weight** — so a pile of TLS problems can never cost more than TLS is worth.

| Category | Weight | | Score | Status |
| --- | --- | --- | --- | --- |
| Connectivity | 25 | | 90–100 | `healthy` |
| HTTP | 20 | | 75–89 | `warning` |
| TLS | 20 | | 50–74 | `degraded` |
| Performance | 15 | | 0–49 | `critical` |
| Security headers | 10 | | | |
| IPv6 | 5 | | | |
| Redirects | 5 | | | |

Weights are configurable, and deductions scale with them:

```java
Options.builder()
    .scoringWeight("tls", 30)      // TLS problems now cost 30 instead of 20
    .scoringWeight("ipv6", 0)      // stop counting IPv6 entirely
    .scoringDeduction(IssueCode.HTTP_TOO_SLOW, 15)
    .build();
```

## Safe mode (SSRF protection)

**On by default.** HostDoctor connects to whatever target it is given, so a service that
exposes it to user input is a server-side request forgery risk. Safe mode refuses:

- loopback (`127.0.0.0/8`, `::1`, `localhost`, `*.localhost`)
- link-local, including the cloud metadata address `169.254.169.254`
- private ranges (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`), CGNAT, multicast, reserved
- IPv4-mapped and NAT64 addresses whose embedded IPv4 falls in any of the above

Three properties matter here:

1. **DNS results are checked, not just the hostname.** A public name that resolves to
   `127.0.0.1` is refused.
2. **Every redirect hop is re-validated.** A public URL that redirects to
   `http://169.254.169.254/` does not get followed — the hop is reported as
   `REDIRECT_BLOCKED` rather than silently followed.
3. **The vetted IP is pinned to the connection**, so DNS cannot be re-pointed between the
   check and the request (DNS rebinding).

A blocked *initial* target throws `TargetBlockedException`; a blocked *redirect* is a finding
in the report, because the check itself succeeded.

Turn it off deliberately when checking your own infrastructure:

```java
new HostDoctor(Options.builder().safeMode(false).build());
```

### Secrets never reach the report

Credential headers are redacted at the source, since reports travel into CI logs and support
tickets:

```json
{ "authorization": "[REDACTED]", "set-cookie": "[REDACTED]" }
```

## CLI

The jar is executable:

```bash
java -jar hostdoctor-1.0.0.jar check https://example.com
```

```
Commands:
  check <target>              Full health check (URL, host, IP or host:port)
  http <url>                  HTTP status, redirects and timing
  tls <host> [port]           TLS certificate validity and expiration
  port <host> <port>          Single TCP port connectivity
  ports <host> <p1,p2,...>    Scan several TCP ports in parallel
  network <host>              IPv4/IPv6 DNS resolution
  redirects <url>             Follow and report the redirect chain
  security <url>              Security response headers

Flags:
  --json                      Machine-readable JSON report
  --timeout=<seconds>         Request timeout (default: 5)
  --connect-timeout=<seconds> TCP connect timeout (default: 5)
  --retries=<n>               Retries after a timeout (default: 0)
  --expect=<code[,code]>      Expected HTTP status code(s)
  --max-redirects=<n>         Redirect limit (default: 10)
  --no-safe-mode              Allow private/internal targets (SSRF guard off)
  --insecure                  Skip TLS verification for HTTP requests
  --ascii                     Plain ASCII output (no unicode symbols)
```

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | healthy |
| 1 | warning |
| 2 | degraded or critical |
| 3 | usage or internal error |

Which makes it a deploy gate:

```bash
hostdoctor check https://api.example.com --expect=200 || exit 1
```

## What HostDoctor does not claim

The security check inspects **observable response headers**. It is a configuration review,
not a vulnerability scan: a perfect score proves the headers are set, never that the site is
secure. Absence of a vulnerability cannot be proven by a request.

Likewise, a report never states as fact something a probe did not establish. If the AAAA
lookup could not be answered, HostDoctor stays silent about IPv6 rather than reporting "no
AAAA record" — the OS resolver hides AAAA records on machines without IPv6 connectivity, and
an unanswered query is not evidence of absence.

## Not in 1.0

Ping, traceroute, MTR, vulnerability scanning, DNS record analysis, batch checks, config
files, and long-running monitoring with alerting are deliberately out of scope for this
release.

## Build

```bash
mvn test      # 210 tests; the HTTP and TCP suites use loopback servers, no external network
mvn package
```

## License

MIT © 1Gbits
