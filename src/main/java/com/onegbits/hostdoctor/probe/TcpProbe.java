package com.onegbits.hostdoctor.probe;

import com.onegbits.hostdoctor.Options;
import com.onegbits.hostdoctor.dns.Resolved;
import com.onegbits.hostdoctor.dns.Resolver;
import com.onegbits.hostdoctor.report.CheckResult;
import com.onegbits.hostdoctor.report.Issue;
import com.onegbits.hostdoctor.report.IssueCode;
import com.onegbits.hostdoctor.report.Severity;
import com.onegbits.hostdoctor.target.TargetPolicy;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class TcpProbe {

    private final Resolver resolver;
    private final PortScanner scanner;

    public TcpProbe(Resolver resolver) {
        this(resolver, new PortScanner());
    }

    public TcpProbe(Resolver resolver, PortScanner scanner) {
        this.resolver = resolver;
        this.scanner = scanner;
    }

    /**
     * @param ports ports to test
     * @param requiredPorts ports that must be open for the target to count as reachable
     * @param resolved reuse of an earlier DNS lookup, or null to resolve here
     */
    public CheckResult run(
        String host,
        List<Integer> ports,
        List<Integer> requiredPorts,
        Options options,
        TargetPolicy policy,
        Resolved resolved
    ) {
        policy.assertHostAllowed(host);

        boolean standalone = resolved == null;
        if (resolved == null) {
            resolved = resolver.resolve(host);
        }

        if (resolved.isEmpty()) {
            List<Issue> issues = new ArrayList<>();
            if (standalone) {
                issues.add(new Issue(
                    IssueCode.DNS_RESOLUTION_FAILED,
                    Severity.CRITICAL,
                    "DNS resolution failed for " + host + ": no A or AAAA records found.",
                    "tcp"
                ));
            }

            Map<String, Object> data = new LinkedHashMap<>();
            data.put("host", host);
            data.put("ip", null);
            data.put("ports", Map.of());
            return new CheckResult("tcp", data, issues);
        }

        policy.assertIpsAllowed(host, resolved.all());
        String ip = resolved.first();

        Map<Integer, PortScanner.ScanResult> results = scanner.scan(ip, ports, options.connectTimeoutMillis());

        // Timeouts may be transient; retry only those.
        for (int attempt = 0; attempt < options.retries(); attempt++) {
            List<Integer> timedOut = new ArrayList<>();
            for (Map.Entry<Integer, PortScanner.ScanResult> entry : results.entrySet()) {
                if (entry.getValue().status().equals("timeout")) {
                    timedOut.add(entry.getKey());
                }
            }
            if (timedOut.isEmpty()) {
                break;
            }
            results.putAll(scanner.scan(ip, timedOut, options.connectTimeoutMillis()));
        }

        List<Issue> issues = new ArrayList<>();
        for (int port : requiredPorts) {
            PortScanner.ScanResult result = results.get(port);
            String status = result != null ? result.status() : "error";
            if (status.equals("open")) {
                continue;
            }

            if (status.equals("timeout")) {
                issues.add(new Issue(
                    IssueCode.CONNECTION_TIMEOUT,
                    Severity.CRITICAL,
                    "TCP connection to " + host + ":" + port + " timed out after "
                        + formatSeconds(options.connectTimeoutMillis()) + "s.",
                    "tcp",
                    Map.of("port", port)
                ));
            } else {
                String message = result != null ? result.error() : null;
                issues.add(new Issue(
                    IssueCode.CONNECTION_REFUSED,
                    Severity.CRITICAL,
                    "TCP connection to " + host + ":" + port + " failed"
                        + (message != null ? " (" + message + ")" : ": connection refused") + ".",
                    "tcp",
                    Map.of("port", port)
                ));
            }
        }

        Map<String, Object> portData = new LinkedHashMap<>();
        for (Map.Entry<Integer, PortScanner.ScanResult> entry : results.entrySet()) {
            PortScanner.ScanResult result = entry.getValue();
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("status", result.status());
            if (result.connectTimeMs() != null) {
                item.put("connect_time_ms", result.connectTimeMs());
            }
            if (result.error() != null) {
                item.put("error", result.error());
            }
            portData.put(String.valueOf(entry.getKey()), item);
        }

        Map<String, Object> data = new LinkedHashMap<>();
        data.put("host", host);
        data.put("ip", ip);
        data.put("ports", portData);
        return new CheckResult("tcp", data, issues);
    }

    private static String formatSeconds(long millis) {
        if (millis % 1000 == 0) {
            return String.valueOf(millis / 1000);
        }
        return String.valueOf(millis / 1000.0);
    }
}
