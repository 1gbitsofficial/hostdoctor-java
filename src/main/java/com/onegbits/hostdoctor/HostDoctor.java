package com.onegbits.hostdoctor;

import com.onegbits.hostdoctor.dns.Resolved;
import com.onegbits.hostdoctor.dns.Resolver;
import com.onegbits.hostdoctor.internal.UrlParts;
import com.onegbits.hostdoctor.probe.HttpProbe;
import com.onegbits.hostdoctor.probe.NetworkProbe;
import com.onegbits.hostdoctor.probe.SecurityHeaders;
import com.onegbits.hostdoctor.probe.TcpProbe;
import com.onegbits.hostdoctor.probe.TlsProbe;
import com.onegbits.hostdoctor.report.CheckResult;
import com.onegbits.hostdoctor.report.HealthStatus;
import com.onegbits.hostdoctor.report.Issue;
import com.onegbits.hostdoctor.report.IssueCode;
import com.onegbits.hostdoctor.report.Report;
import com.onegbits.hostdoctor.report.Severity;
import com.onegbits.hostdoctor.scoring.ScoreCalculator;
import com.onegbits.hostdoctor.target.Target;
import com.onegbits.hostdoctor.target.TargetPolicy;
import com.onegbits.hostdoctor.target.TargetType;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Consumer;
import java.util.regex.Pattern;

/**
 * Health checks for hosts, servers and web services: HTTP, TLS, TCP, DNS,
 * security headers and performance timing, condensed into a normalized
 * report with a 0-100 health score.
 *
 * <pre>{@code
 * HostDoctor doctor = new HostDoctor();
 * Report report = doctor.check("https://example.com");
 * System.out.println(report.toJson());
 * }</pre>
 */
public final class HostDoctor {

    public static final String VERSION = "1.0.0";

    private static final DateTimeFormatter ISO_UTC =
        DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'").withZone(ZoneOffset.UTC);
    private static final Pattern SCHEME = Pattern.compile("^[a-z][a-z0-9+.-]*://", Pattern.CASE_INSENSITIVE);

    private final Options options;
    private final Resolver resolver;
    private final NetworkProbe networkProbe;
    private final TcpProbe tcpProbe;
    private final TlsProbe tlsProbe;
    private final HttpProbe httpProbe;

    public HostDoctor() {
        this(Options.defaults());
    }

    public HostDoctor(Options options) {
        this.options = options;
        this.resolver = new Resolver();
        this.networkProbe = new NetworkProbe(resolver);
        this.tcpProbe = new TcpProbe(resolver);
        this.tlsProbe = new TlsProbe(resolver);
        this.httpProbe = new HttpProbe(resolver);
    }

    /**
     * Full health check: network, TCP, TLS, HTTP, redirects, security
     * headers and performance timing, condensed into one report.
     */
    public Report check(String target) {
        return check(target, null);
    }

    public Report check(String target, Consumer<Options.Builder> customize) {
        Options o = merge(customize);
        Target parsed = Target.parse(target);
        TargetPolicy policy = new TargetPolicy(o.safeMode());
        String startedAt = now();
        long t0 = System.nanoTime();

        policy.assertHostAllowed(parsed.host());

        Map<String, CheckResult> checks = new LinkedHashMap<>();
        List<Issue> issues = new ArrayList<>();

        CheckResult network = networkProbe.run(parsed, o);
        collect(checks, issues, network);

        @SuppressWarnings("unchecked")
        Resolved resolved = new Resolved(
            (List<String>) network.data().get("ipv4"),
            (List<String>) network.data().get("ipv6")
        );

        if (resolved.isEmpty()) {
            if (parsed.type() == TargetType.URL) {
                issues.add(new Issue(
                    IssueCode.HTTP_UNREACHABLE,
                    Severity.CRITICAL,
                    "HTTP is unreachable: " + parsed.host() + " does not resolve.",
                    "http",
                    Map.of("reason", "dns_resolution_failed")
                ));
                if ("https".equals(parsed.scheme())) {
                    issues.add(new Issue(
                        IssueCode.TLS_UNAVAILABLE,
                        Severity.CRITICAL,
                        "TLS could not be tested: " + parsed.host() + " does not resolve.",
                        "tls",
                        Map.of("reason", "dns_resolution_failed")
                    ));
                }
            }

            return buildReport(parsed, o, checks, issues, startedAt, t0);
        }

        policy.assertIpsAllowed(parsed.host(), resolved.all());

        switch (parsed.type()) {
            case URL -> checkUrl(parsed, o, policy, resolved, checks, issues);
            case HOST_PORT -> checkHostPort(parsed, o, policy, resolved, checks, issues);
            case HOST -> checkBareHost(parsed, o, policy, resolved, checks, issues);
        }

        return buildReport(parsed, o, checks, issues, startedAt, t0);
    }

    /** HTTP status, redirects and timing for a URL. */
    public Report http(String url) {
        return http(url, null);
    }

    public Report http(String url, Consumer<Options.Builder> customize) {
        Options o = merge(customize);
        Target parsed = Target.parse(coerceUrl(url));
        TargetPolicy policy = new TargetPolicy(o.safeMode());
        String startedAt = now();
        long t0 = System.nanoTime();

        Map<String, CheckResult> checks = new LinkedHashMap<>();
        List<Issue> issues = new ArrayList<>();
        collect(checks, issues, httpProbe.run(parsed.url(), o, policy));

        return buildReport(parsed, o, checks, issues, startedAt, t0);
    }

    /** TLS certificate validity and expiration on port 443. */
    public Report tls(String host) {
        return tls(host, 443, null);
    }

    public Report tls(String host, int port) {
        return tls(host, port, null);
    }

    public Report tls(String host, int port, Consumer<Options.Builder> customize) {
        Options o = merge(customize);
        Target parsed = Target.parse(host);
        TargetPolicy policy = new TargetPolicy(o.safeMode());
        String startedAt = now();
        long t0 = System.nanoTime();

        Map<String, CheckResult> checks = new LinkedHashMap<>();
        List<Issue> issues = new ArrayList<>();
        collect(checks, issues, tlsProbe.run(
            parsed.host(),
            parsed.port() != null ? parsed.port() : port,
            o,
            policy,
            null
        ));

        return buildReport(parsed, o, checks, issues, startedAt, t0);
    }

    /** Single TCP port connectivity. */
    public Report port(String host, int port) {
        return port(host, port, null);
    }

    public Report port(String host, int port, Consumer<Options.Builder> customize) {
        Options o = merge(customize);
        Target parsed = Target.parse(host);
        TargetPolicy policy = new TargetPolicy(o.safeMode());
        String startedAt = now();
        long t0 = System.nanoTime();

        Map<String, CheckResult> checks = new LinkedHashMap<>();
        List<Issue> issues = new ArrayList<>();
        collect(checks, issues, tcpProbe.run(parsed.host(), List.of(port), List.of(port), o, policy, null));

        return buildReport(parsed, o, checks, issues, startedAt, t0);
    }

    /**
     * Scans several ports in parallel. Closed ports are reported as data,
     * not failures: a scan states facts, it does not require anything.
     */
    public Report ports(String host, List<Integer> ports) {
        return ports(host, ports, null);
    }

    public Report ports(String host, List<Integer> ports, Consumer<Options.Builder> customize) {
        if (ports == null || ports.isEmpty()) {
            throw new IllegalArgumentException("At least one port is required.");
        }

        Options o = merge(customize);
        Target parsed = Target.parse(host);
        TargetPolicy policy = new TargetPolicy(o.safeMode());
        String startedAt = now();
        long t0 = System.nanoTime();

        Map<String, CheckResult> checks = new LinkedHashMap<>();
        List<Issue> issues = new ArrayList<>();
        collect(checks, issues, tcpProbe.run(parsed.host(), ports, List.of(), o, policy, null));

        return buildReport(parsed, o, checks, issues, startedAt, t0);
    }

    /**
     * DNS resolution only; no connection is made, so safe mode does not
     * apply here.
     */
    public Report network(String host) {
        return network(host, null);
    }

    public Report network(String host, Consumer<Options.Builder> customize) {
        Options o = merge(customize);
        Target parsed = Target.parse(host);
        String startedAt = now();
        long t0 = System.nanoTime();

        Map<String, CheckResult> checks = new LinkedHashMap<>();
        List<Issue> issues = new ArrayList<>();
        collect(checks, issues, networkProbe.run(parsed, o));

        return buildReport(parsed, o, checks, issues, startedAt, t0);
    }

    /** Follows and reports the redirect chain of a URL. */
    public Report redirects(String url) {
        return redirects(url, null);
    }

    public Report redirects(String url, Consumer<Options.Builder> customize) {
        Options o = merge(customize);
        Target parsed = Target.parse(coerceUrl(url));
        TargetPolicy policy = new TargetPolicy(o.safeMode());
        String startedAt = now();
        long t0 = System.nanoTime();

        CheckResult http = httpProbe.run(parsed.url(), o, policy);

        Map<String, Object> data = new LinkedHashMap<>();
        Object redirects = http.data().get("redirects");
        if (redirects instanceof Map<?, ?> map) {
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                data.put(String.valueOf(entry.getKey()), entry.getValue());
            }
        } else {
            data.put("count", 0);
            data.put("loop", false);
            data.put("chain", List.of());
        }
        data.put("final_url", http.data().get("final_url"));
        data.put("final_status", http.data().get("status_code"));

        List<Issue> issues = filterIssues(http.issues(), List.of(
            IssueCode.REDIRECT_LOOP,
            IssueCode.TOO_MANY_REDIRECTS,
            IssueCode.REDIRECT_BLOCKED,
            IssueCode.HTTP_UNREACHABLE
        ));

        Map<String, CheckResult> checks = new LinkedHashMap<>();
        checks.put("redirects", new CheckResult("redirects", data, issues));

        return buildReport(parsed, o, checks, issues, startedAt, t0);
    }

    /** Observable security response headers of a URL. */
    public Report security(String url) {
        return security(url, null);
    }

    public Report security(String url, Consumer<Options.Builder> customize) {
        Options o = merge(customize);
        Target parsed = Target.parse(coerceUrl(url));
        TargetPolicy policy = new TargetPolicy(o.safeMode());
        String startedAt = now();
        long t0 = System.nanoTime();

        Map<String, CheckResult> checks = new LinkedHashMap<>();
        List<Issue> issues = new ArrayList<>();

        CheckResult http = httpProbe.run(parsed.url(), o, policy);
        if (Boolean.TRUE.equals(http.data().get("reachable"))) {
            boolean https = String.valueOf(http.data().get("final_url")).startsWith("https:");
            collect(checks, issues, SecurityHeaders.analyze(headersOf(http), https));
        } else {
            collect(checks, issues, http);
        }

        return buildReport(parsed, o, checks, issues, startedAt, t0);
    }

    private void checkUrl(
        Target target,
        Options o,
        TargetPolicy policy,
        Resolved resolved,
        Map<String, CheckResult> checks,
        List<Issue> issues
    ) {
        int port = target.effectivePort();

        CheckResult tcp = tcpProbe.run(target.host(), List.of(port), List.of(port), o, policy, resolved);
        collect(checks, issues, tcp);

        if (!isPortOpen(tcp, port)) {
            Map<String, Object> data = new LinkedHashMap<>();
            data.put("reachable", false);
            data.put("url", target.url());
            data.put("reason", "tcp_connect_failed");
            checks.put("http", new CheckResult("http", data));
            issues.add(new Issue(
                IssueCode.HTTP_UNREACHABLE,
                Severity.CRITICAL,
                "HTTP is unreachable: TCP port " + port + " on " + target.host() + " is not open.",
                "http",
                Map.of("reason", "tcp_connect_failed")
            ));
            if ("https".equals(target.scheme())) {
                issues.add(new Issue(
                    IssueCode.TLS_UNAVAILABLE,
                    Severity.CRITICAL,
                    "TLS could not be tested: TCP port " + port + " on " + target.host() + " is not open.",
                    "tls",
                    Map.of("reason", "tcp_connect_failed")
                ));
            }
            return;
        }

        if ("https".equals(target.scheme())) {
            collect(checks, issues, tlsProbe.run(target.host(), port, o, policy, resolved));
        }

        CheckResult http = httpProbe.run(target.url(), o, policy);
        collect(checks, issues, http);

        if (!Boolean.TRUE.equals(http.data().get("reachable"))) {
            return;
        }

        String finalUrl = String.valueOf(http.data().get("final_url"));

        // A plain-http target that lands on https after redirects still
        // deserves a TLS verdict - for the host that actually serves it.
        if ("http".equals(target.scheme()) && finalUrl.startsWith("https:")) {
            UrlParts finalParts = UrlParts.parse(finalUrl);
            if (finalParts != null && !finalParts.host().isEmpty()) {
                collect(checks, issues, tlsProbe.run(finalParts.host(), finalParts.effectivePort(), o, policy, null));
            }
        }

        boolean https = finalUrl.startsWith("https:");
        collect(checks, issues, SecurityHeaders.analyze(headersOf(http), https));

        addPerformance(checks, http);
    }

    private void checkHostPort(
        Target target,
        Options o,
        TargetPolicy policy,
        Resolved resolved,
        Map<String, CheckResult> checks,
        List<Issue> issues
    ) {
        int port = target.port();

        CheckResult tcp = tcpProbe.run(target.host(), List.of(port), List.of(port), o, policy, resolved);
        collect(checks, issues, tcp);

        if (port == 443 && isPortOpen(tcp, port)) {
            collect(checks, issues, tlsProbe.run(target.host(), port, o, policy, resolved));
        }
    }

    private void checkBareHost(
        Target target,
        Options o,
        TargetPolicy policy,
        Resolved resolved,
        Map<String, CheckResult> checks,
        List<Issue> issues
    ) {
        CheckResult tcp = tcpProbe.run(target.host(), o.ports(), List.of(), o, policy, resolved);
        collect(checks, issues, tcp);

        List<Integer> openPorts = new ArrayList<>();
        boolean sawTimeout = false;
        if (tcp.data().get("ports") instanceof Map<?, ?> portMap) {
            for (Map.Entry<?, ?> entry : portMap.entrySet()) {
                if (!(entry.getValue() instanceof Map<?, ?> result)) {
                    continue;
                }
                Object status = result.get("status");
                if ("open".equals(status)) {
                    openPorts.add(Integer.parseInt(String.valueOf(entry.getKey())));
                } else if ("timeout".equals(status)) {
                    sawTimeout = true;
                }
            }
        }

        if (openPorts.isEmpty()) {
            List<String> portLabels = new ArrayList<>();
            for (int port : o.ports()) {
                portLabels.add(String.valueOf(port));
            }
            issues.add(new Issue(
                sawTimeout ? IssueCode.CONNECTION_TIMEOUT : IssueCode.CONNECTION_REFUSED,
                Severity.CRITICAL,
                "None of the checked TCP ports (" + String.join(", ", portLabels) + ") on "
                    + target.host() + " are reachable.",
                "tcp",
                Map.of("ports", o.ports())
            ));
            return;
        }

        String scheme = null;
        if (openPorts.contains(443)) {
            scheme = "https";
        } else if (openPorts.contains(80)) {
            scheme = "http";
        }
        if (scheme == null) {
            return;
        }

        if (scheme.equals("https")) {
            collect(checks, issues, tlsProbe.run(target.host(), 443, o, policy, resolved));
        }

        CheckResult http = httpProbe.run(scheme + "://" + target.hostForUrl() + "/", o, policy);
        collect(checks, issues, http);

        if (!Boolean.TRUE.equals(http.data().get("reachable"))) {
            return;
        }

        boolean https = String.valueOf(http.data().get("final_url")).startsWith("https:");
        collect(checks, issues, SecurityHeaders.analyze(headersOf(http), https));

        addPerformance(checks, http);
    }

    private Report buildReport(
        Target target,
        Options o,
        Map<String, CheckResult> checks,
        List<Issue> issues,
        String startedAt,
        long t0
    ) {
        int score = new ScoreCalculator(o.scoringWeights(), o.scoringDeductions()).score(issues);

        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("engine", "hostdoctor-java");
        metadata.put("engine_version", VERSION);
        metadata.put("safe_mode", o.safeMode());

        return new Report(
            target,
            HealthStatus.fromScore(score),
            score,
            startedAt,
            Math.round((System.nanoTime() - t0) / 1e6),
            checks,
            issues,
            metadata
        );
    }

    private Options merge(Consumer<Options.Builder> customize) {
        if (customize == null) {
            return options;
        }
        Options.Builder builder = options.toBuilder();
        customize.accept(builder);
        return builder.build();
    }

    private static boolean isPortOpen(CheckResult tcp, int port) {
        if (tcp.data().get("ports") instanceof Map<?, ?> ports
            && ports.get(String.valueOf(port)) instanceof Map<?, ?> result) {
            return "open".equals(result.get("status"));
        }
        return false;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> headersOf(CheckResult http) {
        Object headers = http.data().get("headers");
        return headers instanceof Map<?, ?> map ? (Map<String, Object>) map : Map.of();
    }

    private static void addPerformance(Map<String, CheckResult> checks, CheckResult http) {
        if (http.data().get("timing") instanceof Map<?, ?> timing) {
            Map<String, Object> data = new LinkedHashMap<>();
            for (Map.Entry<?, ?> entry : timing.entrySet()) {
                data.put(String.valueOf(entry.getKey()), entry.getValue());
            }
            checks.put("performance", new CheckResult("performance", data));
        }
    }

    private static void collect(Map<String, CheckResult> checks, List<Issue> issues, CheckResult check) {
        checks.put(check.name(), check);
        issues.addAll(check.issues());
    }

    private static List<Issue> filterIssues(List<Issue> issues, List<String> codes) {
        List<Issue> out = new ArrayList<>();
        for (Issue issue : issues) {
            if (codes.contains(issue.code())) {
                out.add(issue);
            }
        }
        return out;
    }

    private static String coerceUrl(String url) {
        String trimmed = url == null ? "" : url.trim();
        return SCHEME.matcher(trimmed).find() ? trimmed : "https://" + trimmed;
    }

    private static String now() {
        return ISO_UTC.format(Instant.now());
    }
}
