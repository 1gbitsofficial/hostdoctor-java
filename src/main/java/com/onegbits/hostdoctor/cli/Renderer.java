package com.onegbits.hostdoctor.cli;

import com.onegbits.hostdoctor.report.Issue;
import com.onegbits.hostdoctor.report.Report;
import com.onegbits.hostdoctor.report.Severity;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

final class Renderer {

    private Renderer() {
    }

    static String render(Report report, boolean ascii) {
        String ok = ascii ? "+" : "✓";
        String warn = ascii ? "!" : "⚠";
        String fail = ascii ? "x" : "✗";

        List<String> lines = new ArrayList<>();
        lines.add("");
        lines.add("HostDoctor");
        lines.add("");
        lines.add(row("Target", report.target().input()));
        lines.add(row("Time", report.startedAt() + " (" + report.durationMs() + " ms)"));
        lines.add("");

        for (Map.Entry<String, com.onegbits.hostdoctor.report.CheckResult> entry : report.checks().entrySet()) {
            String symbol = symbolFor(report.issuesForCheck(entry.getKey()), ok, warn, fail);
            lines.addAll(describeCheck(entry.getKey(), entry.getValue().data(), symbol));
        }

        if (!report.issues().isEmpty()) {
            lines.add("");
            lines.add("Issues");
            for (Issue issue : report.issues()) {
                String symbol = switch (issue.severity()) {
                    case CRITICAL -> fail;
                    case WARNING -> warn;
                    case INFO -> "i";
                };
                lines.add(String.format("  %s %-24s %s", symbol, issue.code(), issue.message()));
            }
        }

        lines.add("");
        lines.add(String.format("Score: %d/100", report.score()));
        lines.add("Status: " + ucfirst(report.status().value()));
        lines.add("");

        return String.join(System.lineSeparator(), lines);
    }

    private static String symbolFor(List<Issue> issues, String ok, String warn, String fail) {
        String symbol = ok;
        for (Issue issue : issues) {
            if (issue.severity() == Severity.CRITICAL) {
                return fail;
            }
            if (issue.severity() == Severity.WARNING) {
                symbol = warn;
            }
        }
        return symbol;
    }

    private static List<String> describeCheck(String name, Map<String, Object> data, String symbol) {
        return switch (name) {
            case "network" -> List.of(row("Network", symbol + "  " + describeNetwork(data)));
            case "tcp" -> describeTcp(data, symbol);
            case "tls" -> List.of(row("TLS", symbol + "  " + describeTls(data)));
            case "http" -> List.of(row("HTTP", symbol + "  " + describeHttp(data)));
            case "redirects" -> describeRedirects(data, symbol);
            case "security" -> List.of(row("Security", symbol + "  " + describeSecurity(data)));
            case "performance" -> List.of(row("Timing", describeTiming(data)));
            default -> List.of(row(ucfirst(name), symbol));
        };
    }

    private static String describeNetwork(Map<String, Object> data) {
        List<String> parts = new ArrayList<>();
        List<?> ipv4 = data.get("ipv4") instanceof List<?> list ? list : List.of();
        List<?> ipv6 = data.get("ipv6") instanceof List<?> list ? list : List.of();

        if (!ipv4.isEmpty()) {
            List<String> shown = new ArrayList<>();
            for (int i = 0; i < Math.min(3, ipv4.size()); i++) {
                shown.add(String.valueOf(ipv4.get(i)));
            }
            parts.add("IPv4 " + String.join(", ", shown));
        } else {
            parts.add("IPv4 unavailable");
        }
        parts.add(!ipv6.isEmpty() ? "IPv6 available" : "IPv6 unavailable");

        return String.join(" | ", parts);
    }

    private static List<String> describeTcp(Map<String, Object> data, String symbol) {
        if (!(data.get("ports") instanceof Map<?, ?> ports) || ports.isEmpty()) {
            return List.of(row("TCP", symbol + "  no ports tested"));
        }

        List<String> lines = new ArrayList<>();
        for (Map.Entry<?, ?> entry : ports.entrySet()) {
            String status = "unknown";
            Object connectTime = null;
            if (entry.getValue() instanceof Map<?, ?> result) {
                status = result.get("status") != null ? String.valueOf(result.get("status")) : "unknown";
                connectTime = result.get("connect_time_ms");
            }
            String detail = status;
            if (status.equals("open") && connectTime != null) {
                detail += " (" + num(connectTime) + " ms)";
            }
            String portSymbol = status.equals("open")
                ? symbol
                : (symbol.equals("+") || symbol.equals("✓") ? "!" : symbol);
            lines.add(row("TCP :" + entry.getKey(), portSymbol + "  " + detail));
        }
        return lines;
    }

    private static String describeTls(Map<String, Object> data) {
        if (!Boolean.TRUE.equals(data.get("enabled"))) {
            return "unavailable";
        }

        List<String> parts = new ArrayList<>();
        parts.add(data.get("protocol") != null ? String.valueOf(data.get("protocol")) : "TLS");
        parts.add(Boolean.TRUE.equals(data.get("valid")) ? "valid" : "INVALID");

        if (data.get("certificate") instanceof Map<?, ?> cert) {
            Object days = cert.get("days_remaining");
            if (days != null) {
                parts.add(num(days) + " days remaining");
            }
            Object issuer = cert.get("issuer");
            if (issuer != null) {
                parts.add(String.valueOf(issuer));
            }
        }

        return String.join(" | ", parts);
    }

    private static String describeHttp(Map<String, Object> data) {
        if (!Boolean.TRUE.equals(data.get("reachable"))) {
            return "unreachable (" + data.getOrDefault("reason", "unknown") + ")";
        }

        List<String> parts = new ArrayList<>();
        parts.add(String.valueOf(data.getOrDefault("status_code", "?")));
        if (data.get("protocol") != null) {
            parts.add(String.valueOf(data.get("protocol")));
        }
        if (data.get("response_time_ms") instanceof Number time) {
            parts.add(time.intValue() + " ms");
        }
        int redirectCount = 0;
        if (data.get("redirects") instanceof Map<?, ?> redirects
            && redirects.get("count") instanceof Number count) {
            redirectCount = count.intValue();
        }
        if (redirectCount > 0) {
            parts.add(redirectCount + " redirect" + (redirectCount > 1 ? "s" : ""));
        }

        return String.join(" | ", parts);
    }

    private static List<String> describeRedirects(Map<String, Object> data, String symbol) {
        List<String> lines = new ArrayList<>();
        int count = data.get("count") instanceof Number n ? n.intValue() : 0;
        boolean loop = Boolean.TRUE.equals(data.get("loop"));
        String summary = count + " redirect" + (count == 1 ? "" : "s") + (loop ? " | LOOP DETECTED" : "");
        lines.add(row("Redirects", symbol + "  " + summary));

        if (data.get("chain") instanceof List<?> chain) {
            for (Object item : chain) {
                if (item instanceof Map<?, ?> hop) {
                    Object status = hop.get("status");
                    Object url = hop.get("url");
                    lines.add(String.format("    %-4s %s",
                        status != null ? status : "?",
                        url != null ? url : ""));
                }
            }
        }
        return lines;
    }

    private static String describeSecurity(Map<String, Object> data) {
        int present = 0;
        int applicable = 0;
        List<String> missing = new ArrayList<>();
        if (data.get("headers") instanceof Map<?, ?> headers) {
            for (Map.Entry<?, ?> entry : headers.entrySet()) {
                if (!(entry.getValue() instanceof Map<?, ?> info)) {
                    continue;
                }
                Object presentFlag = info.get("present");
                if (presentFlag == null) {
                    continue;
                }
                applicable++;
                if (Boolean.TRUE.equals(presentFlag)) {
                    present++;
                } else {
                    missing.add(String.valueOf(entry.getKey()).replace('_', '-'));
                }
            }
        }

        String summary = String.format("%d/%d headers present (score %s)",
            present, applicable, num(data.getOrDefault("score", 0)));
        if (!missing.isEmpty()) {
            summary += " | missing: " + String.join(", ", missing.subList(0, Math.min(3, missing.size())));
            if (missing.size() > 3) {
                summary += ", ...";
            }
        }
        return summary;
    }

    private static String describeTiming(Map<String, Object> data) {
        String[][] labels = {
            {"dns_ms", "DNS"},
            {"tcp_connect_ms", "TCP"},
            {"tls_handshake_ms", "TLS"},
            {"ttfb_ms", "TTFB"},
            {"total_ms", "Total"},
        };
        List<String> parts = new ArrayList<>();
        for (String[] label : labels) {
            if (data.get(label[0]) instanceof Number value) {
                parts.add(label[1] + " " + value.intValue() + " ms");
            }
        }
        return parts.isEmpty() ? "n/a" : String.join(" | ", parts);
    }

    /** Renders numbers PHP-style: whole doubles lose their ".0". */
    private static String num(Object value) {
        if (value instanceof Double d && d == Math.rint(d) && !d.isInfinite()) {
            return String.valueOf(d.longValue());
        }
        return String.valueOf(value);
    }

    private static String ucfirst(String s) {
        return s.isEmpty() ? s : Character.toUpperCase(s.charAt(0)) + s.substring(1);
    }

    private static String row(String label, String value) {
        return String.format("%-12s %s", label, value);
    }
}
