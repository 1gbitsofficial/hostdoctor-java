package com.onegbits.hostdoctor.probe;

import com.onegbits.hostdoctor.report.CheckResult;
import com.onegbits.hostdoctor.report.Issue;
import com.onegbits.hostdoctor.report.IssueCode;
import com.onegbits.hostdoctor.report.Severity;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Inspects observable security response headers. This is a configuration
 * review, not a vulnerability scan: a perfect score here proves the headers
 * are set, never that the site is "secure".
 */
public final class SecurityHeaders {

    private record Check(String header, String key, int weight, Severity severityWhenMissing, boolean httpsOnly) {
    }

    private static final List<Check> CHECKS = List.of(
        new Check("strict-transport-security", "strict_transport_security", 3, Severity.WARNING, true),
        new Check("content-security-policy", "content_security_policy", 3, Severity.WARNING, false),
        new Check("x-content-type-options", "x_content_type_options", 1, Severity.INFO, false),
        new Check("referrer-policy", "referrer_policy", 1, Severity.INFO, false),
        new Check("permissions-policy", "permissions_policy", 1, Severity.INFO, false),
        new Check("x-frame-options", "x_frame_options", 1, Severity.INFO, false)
    );

    private SecurityHeaders() {
    }

    /**
     * @param headers response headers with lowercase names; values are
     *                strings or lists of strings
     * @param https whether the final response was served over TLS
     */
    public static CheckResult analyze(Map<String, Object> headers, boolean https) {
        List<Issue> issues = new ArrayList<>();
        Map<String, Object> reported = new LinkedHashMap<>();
        int maxPenalty = 0;
        int penalty = 0;

        for (Check check : CHECKS) {
            if (check.httpsOnly() && !https) {
                Map<String, Object> entry = new LinkedHashMap<>();
                entry.put("present", null);
                entry.put("note", "not applicable without TLS");
                reported.put(check.key(), entry);
                continue;
            }

            maxPenalty += check.weight();
            String value = headerValue(headers, check.header());

            // frame-ancestors in CSP supersedes X-Frame-Options.
            if (check.header().equals("x-frame-options") && value == null) {
                String csp = headerValue(headers, "content-security-policy");
                if (csp != null && csp.toLowerCase(Locale.ROOT).contains("frame-ancestors")) {
                    Map<String, Object> entry = new LinkedHashMap<>();
                    entry.put("present", true);
                    entry.put("note", "covered by Content-Security-Policy frame-ancestors");
                    reported.put(check.key(), entry);
                    continue;
                }
            }

            if (value != null) {
                Map<String, Object> entry = new LinkedHashMap<>();
                entry.put("present", true);
                entry.put("value", value);
                reported.put(check.key(), entry);
                continue;
            }

            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("present", false);
            reported.put(check.key(), entry);
            penalty += check.weight();

            String canonical = canonicalName(check.header());
            issues.add(new Issue(
                IssueCode.SECURITY_HEADER_MISSING,
                check.severityWhenMissing(),
                canonical + " header is missing.",
                "security",
                Map.of("header", canonical, "penalty", check.weight())
            ));
        }

        int score = maxPenalty > 0 ? (int) Math.round((maxPenalty - penalty) / (double) maxPenalty * 100) : 100;

        Map<String, Object> data = new LinkedHashMap<>();
        data.put("score", score);
        data.put("headers", reported);
        return new CheckResult("security", data, issues);
    }

    private static String headerValue(Map<String, Object> headers, String name) {
        Object value = headers.get(name);
        if (value == null) {
            return null;
        }
        if (value instanceof List<?> list) {
            return list.isEmpty() ? null : String.valueOf(list.get(0));
        }
        return String.valueOf(value);
    }

    private static String canonicalName(String header) {
        String[] parts = header.split("-");
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < parts.length; i++) {
            if (i > 0) {
                sb.append('-');
            }
            if (!parts[i].isEmpty()) {
                sb.append(Character.toUpperCase(parts[i].charAt(0))).append(parts[i].substring(1));
            }
        }
        return sb.toString();
    }
}
