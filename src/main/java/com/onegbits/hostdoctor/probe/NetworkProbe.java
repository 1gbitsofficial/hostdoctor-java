package com.onegbits.hostdoctor.probe;

import com.onegbits.hostdoctor.Options;
import com.onegbits.hostdoctor.dns.Resolved;
import com.onegbits.hostdoctor.dns.Resolver;
import com.onegbits.hostdoctor.report.CheckResult;
import com.onegbits.hostdoctor.report.Issue;
import com.onegbits.hostdoctor.report.IssueCode;
import com.onegbits.hostdoctor.report.Severity;
import com.onegbits.hostdoctor.target.Target;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class NetworkProbe {

    private final Resolver resolver;

    public NetworkProbe(Resolver resolver) {
        this.resolver = resolver;
    }

    public CheckResult run(Target target, Options options) {
        if (target.isIp()) {
            List<String> ipv4 = target.isIpv4() ? List.of(target.host()) : List.of();
            List<String> ipv6 = target.isIpv6() ? List.of(target.host()) : List.of();
            return new CheckResult("network", data(target.host(), ipv4, ipv6, 0.0));
        }

        long start = System.nanoTime();
        Resolved resolved = resolver.resolve(target.host());
        double resolveMs = Math.round((System.nanoTime() - start) / 1e5) / 10.0;

        List<Issue> issues = new ArrayList<>();
        if (resolved.isEmpty()) {
            issues.add(new Issue(
                IssueCode.DNS_RESOLUTION_FAILED,
                Severity.CRITICAL,
                "DNS resolution failed for " + target.host() + ": no A or AAAA records found.",
                "network"
            ));
        } else if (resolved.ipv6().isEmpty() && resolved.ipv6Determined()) {
            // Only claimed when DNS actually answered the AAAA query; the OS
            // resolver hides AAAA records on hosts without IPv6 connectivity,
            // and absence of an answer is not absence of a record.
            issues.add(new Issue(
                IssueCode.IPV6_UNAVAILABLE,
                Severity.INFO,
                target.host() + " has no AAAA record; the service is not reachable over IPv6.",
                "network"
            ));
        }

        Map<String, Object> data = data(target.host(), resolved.ipv4(), resolved.ipv6(), resolveMs);
        if (!resolved.ipv6Determined()) {
            data.put("ipv6_determined", false);
        }

        return new CheckResult("network", data, issues);
    }

    private static Map<String, Object> data(String host, List<String> ipv4, List<String> ipv6, double resolveMs) {
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("host", host);
        data.put("ipv4", ipv4);
        data.put("ipv6", ipv6);
        data.put("ipv4_available", !ipv4.isEmpty());
        data.put("ipv6_available", !ipv6.isEmpty());
        data.put("resolve_time_ms", resolveMs);
        return data;
    }
}
