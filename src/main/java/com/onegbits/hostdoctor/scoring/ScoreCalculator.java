package com.onegbits.hostdoctor.scoring;

import com.onegbits.hostdoctor.report.Issue;
import com.onegbits.hostdoctor.report.IssueCode;
import com.onegbits.hostdoctor.report.Severity;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Turns issues into a 0-100 health score. Every issue code belongs to a
 * category; deductions accumulate per category and are capped at the
 * category weight, so a pile of TLS problems can never erase more points
 * than the TLS category is worth.
 */
public final class ScoreCalculator {

    public static final Map<String, Double> DEFAULT_WEIGHTS = defaultWeights();

    public static final Map<String, String> CATEGORY_BY_CODE = categoryByCode();

    public static final Map<String, Double> DEFAULT_DEDUCTIONS = defaultDeductions();

    private static final double OTHER_CATEGORY_CAP = 10;

    private final Map<String, Double> weights;
    private final Map<String, Double> deductions;

    public ScoreCalculator() {
        this(Map.of(), Map.of());
    }

    public ScoreCalculator(Map<String, Double> weightOverrides, Map<String, Double> deductionOverrides) {
        for (Map.Entry<String, Double> entry : weightOverrides.entrySet()) {
            if (!DEFAULT_WEIGHTS.containsKey(entry.getKey())) {
                throw new IllegalArgumentException(
                    "Unknown scoring category '" + entry.getKey() + "'. Known: "
                        + String.join(", ", DEFAULT_WEIGHTS.keySet()) + "."
                );
            }
            if (entry.getValue() == null || entry.getValue() < 0) {
                throw new IllegalArgumentException(
                    "Scoring weight for '" + entry.getKey() + "' must be a non-negative number."
                );
            }
        }

        Map<String, Double> weights = new LinkedHashMap<>(DEFAULT_WEIGHTS);
        weights.putAll(weightOverrides);
        this.weights = weights;

        Map<String, Double> deductions = new LinkedHashMap<>(DEFAULT_DEDUCTIONS);
        deductions.putAll(deductionOverrides);
        this.deductions = deductions;
    }

    public int score(List<Issue> issues) {
        Map<String, Double> byCategory = new HashMap<>();

        for (Issue issue : issues) {
            String category = CATEGORY_BY_CODE.getOrDefault(issue.code(), "other");

            double points;
            Object penalty = issue.data().get("penalty");
            if (penalty instanceof Number number) {
                points = number.doubleValue();
            } else {
                Double deduction = deductions.get(issue.code());
                points = deduction != null ? deduction : severityDefault(issue.severity());
            }

            // Scale deductions when the category weight was customized, so a
            // heavier category also punishes harder.
            Double defaultWeight = DEFAULT_WEIGHTS.get(category);
            if (defaultWeight != null && defaultWeight > 0 && !weights.get(category).equals(defaultWeight)) {
                points = points * weights.get(category) / defaultWeight;
            }

            byCategory.merge(category, points, Double::sum);
        }

        double total = 0;
        for (Map.Entry<String, Double> entry : byCategory.entrySet()) {
            Double cap = weights.get(entry.getKey());
            total += Math.min(entry.getValue(), cap != null ? cap : OTHER_CATEGORY_CAP);
        }

        return Math.max(0, Math.min(100, 100 - (int) Math.round(total)));
    }

    private static double severityDefault(Severity severity) {
        return switch (severity) {
            case CRITICAL -> 10;
            case WARNING -> 5;
            case INFO -> 1;
        };
    }

    private static Map<String, Double> defaultWeights() {
        Map<String, Double> weights = new LinkedHashMap<>();
        weights.put("connectivity", 25.0);
        weights.put("http", 20.0);
        weights.put("tls", 20.0);
        weights.put("performance", 15.0);
        weights.put("security", 10.0);
        weights.put("ipv6", 5.0);
        weights.put("redirects", 5.0);
        return Map.copyOf(weights);
    }

    private static Map<String, String> categoryByCode() {
        Map<String, String> categories = new LinkedHashMap<>();
        categories.put(IssueCode.DNS_RESOLUTION_FAILED, "connectivity");
        categories.put(IssueCode.CONNECTION_REFUSED, "connectivity");
        categories.put(IssueCode.CONNECTION_TIMEOUT, "connectivity");
        categories.put(IssueCode.HTTP_UNREACHABLE, "http");
        categories.put(IssueCode.HTTP_UNEXPECTED_STATUS, "http");
        categories.put(IssueCode.TLS_UNAVAILABLE, "tls");
        categories.put(IssueCode.TLS_INVALID, "tls");
        categories.put(IssueCode.TLS_EXPIRED, "tls");
        categories.put(IssueCode.TLS_HOSTNAME_MISMATCH, "tls");
        categories.put(IssueCode.TLS_EXPIRING_SOON, "tls");
        categories.put(IssueCode.HTTP_TOO_SLOW, "performance");
        categories.put(IssueCode.SECURITY_HEADER_MISSING, "security");
        categories.put(IssueCode.IPV6_UNAVAILABLE, "ipv6");
        categories.put(IssueCode.REDIRECT_LOOP, "redirects");
        categories.put(IssueCode.TOO_MANY_REDIRECTS, "redirects");
        categories.put(IssueCode.REDIRECT_BLOCKED, "redirects");
        return Map.copyOf(categories);
    }

    private static Map<String, Double> defaultDeductions() {
        Map<String, Double> deductions = new LinkedHashMap<>();
        deductions.put(IssueCode.DNS_RESOLUTION_FAILED, 25.0);
        deductions.put(IssueCode.CONNECTION_REFUSED, 25.0);
        deductions.put(IssueCode.CONNECTION_TIMEOUT, 25.0);
        deductions.put(IssueCode.HTTP_UNREACHABLE, 20.0);
        deductions.put(IssueCode.HTTP_UNEXPECTED_STATUS, 20.0);
        deductions.put(IssueCode.TLS_UNAVAILABLE, 20.0);
        deductions.put(IssueCode.TLS_INVALID, 20.0);
        deductions.put(IssueCode.TLS_EXPIRED, 20.0);
        deductions.put(IssueCode.TLS_HOSTNAME_MISMATCH, 20.0);
        deductions.put(IssueCode.TLS_EXPIRING_SOON, 5.0);
        deductions.put(IssueCode.HTTP_TOO_SLOW, 10.0);
        deductions.put(IssueCode.SECURITY_HEADER_MISSING, 1.0);
        deductions.put(IssueCode.IPV6_UNAVAILABLE, 2.0);
        deductions.put(IssueCode.REDIRECT_LOOP, 5.0);
        deductions.put(IssueCode.TOO_MANY_REDIRECTS, 5.0);
        deductions.put(IssueCode.REDIRECT_BLOCKED, 5.0);
        return Map.copyOf(deductions);
    }
}
