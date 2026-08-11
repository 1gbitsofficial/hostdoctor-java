package com.onegbits.hostdoctor.probe;

import com.onegbits.hostdoctor.Options;
import com.onegbits.hostdoctor.dns.Resolved;
import com.onegbits.hostdoctor.dns.Resolver;
import com.onegbits.hostdoctor.exception.TargetBlockedException;
import com.onegbits.hostdoctor.internal.HttpTransport;
import com.onegbits.hostdoctor.internal.RawHttpClient;
import com.onegbits.hostdoctor.internal.RawHttpClient.RequestError;
import com.onegbits.hostdoctor.internal.RawHttpClient.Response;
import com.onegbits.hostdoctor.internal.RawHttpClient.Result;
import com.onegbits.hostdoctor.internal.Redactor;
import com.onegbits.hostdoctor.internal.UrlParts;
import com.onegbits.hostdoctor.internal.UrlResolver;
import com.onegbits.hostdoctor.report.CheckResult;
import com.onegbits.hostdoctor.report.Issue;
import com.onegbits.hostdoctor.report.IssueCode;
import com.onegbits.hostdoctor.report.Severity;
import com.onegbits.hostdoctor.target.TargetPolicy;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Follows redirects manually, one request per hop, so every hop can be
 * re-validated against the SSRF policy and recorded in the chain. In safe
 * mode the resolved (and vetted) IP is pinned into the connection to prevent
 * DNS rebinding between validation and connection.
 */
public final class HttpProbe {

    private final Resolver resolver;
    private final HttpTransport transport;

    public HttpProbe(Resolver resolver) {
        this(resolver, new RawHttpClient());
    }

    public HttpProbe(Resolver resolver, HttpTransport transport) {
        this.resolver = resolver;
        this.transport = transport;
    }

    public CheckResult run(String url, Options options, TargetPolicy policy) {
        List<Issue> issues = new ArrayList<>();
        List<Map<String, Object>> chain = new ArrayList<>();
        Set<String> visited = new HashSet<>();
        String current = url;
        Response finalResponse = null;
        RequestError failureError = null;
        String failureUrl = null;
        int failureHop = 0;
        boolean loop = false;
        Boolean tlsVerified = null;

        for (int hop = 0; ; hop++) {
            UrlParts parts = UrlParts.parse(current);
            if (parts == null) {
                failureError = new RequestError("request_failed", "could not parse URL '" + current + "'");
                failureUrl = current;
                failureHop = hop;
                break;
            }

            String pinIp = null;
            try {
                policy.assertHostAllowed(parts.host());
                if (policy.safeMode()) {
                    Resolved resolved = resolver.resolve(parts.host());
                    if (!resolved.isEmpty()) {
                        policy.assertIpsAllowed(parts.host(), resolved.all());
                        pinIp = resolved.first();
                    }
                }
            } catch (TargetBlockedException e) {
                if (hop == 0) {
                    throw e;
                }
                issues.add(new Issue(
                    IssueCode.REDIRECT_BLOCKED,
                    Severity.WARNING,
                    "Redirect to '" + current + "' was not followed: the destination is blocked in safe mode.",
                    "http",
                    Map.of("url", current)
                ));
                break;
            }

            visited.add(current.toLowerCase(Locale.ROOT));
            Result result = requestWithRetries(current, options, pinIp, false);

            if (result instanceof RequestError error) {
                // A trust failure is a TLS finding, not an availability one;
                // retry unverified unless the request carries credentials.
                if (error.isTlsVerificationFailure() && options.verifyTls() && !hasSensitiveHeaders(options)) {
                    result = requestWithRetries(current, options, pinIp, true);
                    if (result instanceof Response) {
                        tlsVerified = false;
                    }
                }

                if (result instanceof RequestError stillError) {
                    failureError = stillError;
                    failureUrl = current;
                    failureHop = hop;
                    break;
                }
            }

            Response response = (Response) result;
            if (tlsVerified == null && "https".equals(parts.scheme())) {
                tlsVerified = response.tlsVerified();
            }

            Map<String, Object> hopEntry = new LinkedHashMap<>();
            hopEntry.put("url", current);
            hopEntry.put("status", response.status());
            hopEntry.put("response_time_ms", response.timing().totalMs());
            chain.add(hopEntry);
            finalResponse = response;

            if (!response.isRedirect() || response.location() == null) {
                break;
            }

            if (chain.size() > options.maxRedirects()) {
                issues.add(new Issue(
                    IssueCode.TOO_MANY_REDIRECTS,
                    Severity.WARNING,
                    "Stopped following redirects after " + options.maxRedirects() + " hops.",
                    "http",
                    Map.of("max_redirects", options.maxRedirects())
                ));
                break;
            }

            String next = UrlResolver.resolve(current, response.location());
            if (next == null) {
                break;
            }
            UrlParts nextParts = UrlParts.parse(next);
            String nextScheme = nextParts != null ? nextParts.scheme() : schemeOf(next);
            if (!"http".equals(nextScheme) && !"https".equals(nextScheme)) {
                issues.add(new Issue(
                    IssueCode.REDIRECT_BLOCKED,
                    Severity.WARNING,
                    "Redirect to non-HTTP location '" + next + "' was not followed.",
                    "http",
                    Map.of("url", next)
                ));
                break;
            }

            if (visited.contains(next.toLowerCase(Locale.ROOT))) {
                loop = true;
                issues.add(new Issue(
                    IssueCode.REDIRECT_LOOP,
                    Severity.CRITICAL,
                    "Redirect loop detected: '" + next + "' was already visited.",
                    "http",
                    Map.of("url", next)
                ));
                break;
            }

            current = next;
        }

        int redirectCount = 0;
        for (Map<String, Object> hopEntry : chain) {
            int status = (int) hopEntry.get("status");
            if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
                redirectCount++;
            }
        }

        Map<String, Object> redirects = new LinkedHashMap<>();
        redirects.put("count", finalResponse == null ? chain.size() : redirectCount);
        redirects.put("loop", loop);
        redirects.put("chain", chain);

        if (finalResponse == null) {
            RequestError error = failureError != null
                ? failureError
                : new RequestError("request_failed", "no response");
            issues.add(new Issue(
                IssueCode.HTTP_UNREACHABLE,
                Severity.CRITICAL,
                "HTTP request to " + url + " failed: " + error.message() + ".",
                "http",
                Map.of("reason", error.reason(), "url", failureUrl != null ? failureUrl : url)
            ));

            Map<String, Object> data = new LinkedHashMap<>();
            data.put("reachable", false);
            data.put("url", url);
            data.put("reason", error.reason());
            data.put("error", error.message());
            data.put("redirects", redirects);
            return new CheckResult("http", data, issues);
        }

        if (failureError != null) {
            issues.add(new Issue(
                IssueCode.HTTP_UNREACHABLE,
                Severity.CRITICAL,
                "Request to '" + failureUrl + "' (redirect hop " + failureHop + ") failed: "
                    + failureError.message() + ".",
                "http",
                Map.of("reason", failureError.reason(), "url", failureUrl)
            ));
        }

        boolean statusOk = options.expectedStatus() != null
            ? options.expectedStatus().contains(finalResponse.status())
            : finalResponse.status() < 400;

        if (!statusOk) {
            String expectation = options.expectedStatus() != null
                ? "expected " + joinOr(options.expectedStatus())
                : "expected a non-error status";
            issues.add(new Issue(
                IssueCode.HTTP_UNEXPECTED_STATUS,
                finalResponse.status() >= 500 || options.expectedStatus() != null ? Severity.CRITICAL : Severity.WARNING,
                "HTTP returned status " + finalResponse.status() + " (" + expectation + ").",
                "http",
                mapOf("status_code", finalResponse.status(), "expected", options.expectedStatus())
            ));
        }

        Double responseTimeMs = finalResponse.timing().totalMs();
        if (responseTimeMs != null && responseTimeMs > options.slowResponseMs()) {
            issues.add(new Issue(
                IssueCode.HTTP_TOO_SLOW,
                Severity.WARNING,
                String.format("Response took %d ms (threshold: %d ms).",
                    responseTimeMs.intValue(), options.slowResponseMs()),
                "performance",
                Map.of("response_time_ms", responseTimeMs, "threshold_ms", options.slowResponseMs())
            ));
        }

        String finalUrl = !chain.isEmpty() ? (String) chain.get(chain.size() - 1).get("url") : url;
        String contentLength = finalResponse.header("content-length");

        Double dnsMs = finalResponse.timing().dnsMs();
        Double connectMs = finalResponse.timing().connectMs();
        Double appconnectMs = finalResponse.timing().appconnectMs();
        Double ttfbMs = finalResponse.timing().ttfbMs();

        Map<String, Object> timing = new LinkedHashMap<>();
        timing.put("dns_ms", dnsMs);
        timing.put("tcp_connect_ms", connectMs != null && dnsMs != null
            ? Math.max(0, Math.round((connectMs - dnsMs) * 10) / 10.0)
            : null);
        timing.put("tls_handshake_ms", appconnectMs != null && appconnectMs > 0 && connectMs != null
            ? Math.max(0, Math.round((appconnectMs - connectMs) * 10) / 10.0)
            : null);
        timing.put("ttfb_ms", ttfbMs);
        timing.put("total_ms", responseTimeMs);

        Map<String, Object> data = new LinkedHashMap<>();
        data.put("reachable", true);
        data.put("url", url);
        data.put("final_url", finalUrl);
        data.put("status_code", finalResponse.status());
        data.put("status_ok", statusOk);
        data.put("protocol", finalResponse.protocol());
        data.put("ip", finalResponse.ip());
        data.put("response_time_ms", responseTimeMs);
        data.put("ttfb_ms", ttfbMs);
        data.put("connect_time_ms", connectMs);
        data.put("redirects", redirects);
        data.put("content_type", finalResponse.header("content-type"));
        data.put("content_length", contentLength != null && isNumeric(contentLength)
            ? Long.parseLong(contentLength.trim())
            : (finalResponse.bodyTruncated() ? null : finalResponse.bodyBytes()));
        data.put("compression", finalResponse.header("content-encoding"));
        data.put("server", finalResponse.header("server"));
        data.put("body_truncated", finalResponse.bodyTruncated());
        data.put("timing", timing);
        data.put("headers", Redactor.headers(finalResponse.headers()));

        if (options.expectedStatus() != null) {
            data.put("expected_status", options.expectedStatus());
        }
        if (tlsVerified != null) {
            data.put("tls_verified", tlsVerified);
        }
        if (!options.headers().isEmpty()) {
            Map<String, Object> requestHeaders = new LinkedHashMap<>();
            for (Map.Entry<String, String> entry : options.headers().entrySet()) {
                requestHeaders.put(entry.getKey().toLowerCase(Locale.ROOT), entry.getValue());
            }
            Map<String, Object> request = new LinkedHashMap<>();
            request.put("method", options.method());
            request.put("headers", Redactor.headers(requestHeaders));
            data.put("request", request);
        }

        return new CheckResult("http", data, issues);
    }

    private Result requestWithRetries(String url, Options options, String pinIp, boolean forceUnverified) {
        int attempts = 1 + options.retries();
        Result result = new RequestError("request_failed", "request was not attempted");

        for (int attempt = 0; attempt < attempts; attempt++) {
            result = transport.request(url, options, pinIp, forceUnverified);
            if (result instanceof Response || !((RequestError) result).isTimeout()) {
                return result;
            }
        }

        return result;
    }

    private static boolean hasSensitiveHeaders(Options options) {
        for (String name : options.headers().keySet()) {
            if (Redactor.isSensitive(name)) {
                return true;
            }
        }
        return false;
    }

    private static String schemeOf(String url) {
        int end = url.indexOf("://");
        return end > 0 ? url.substring(0, end).toLowerCase(Locale.ROOT) : "";
    }

    private static boolean isNumeric(String s) {
        String trimmed = s.trim();
        if (trimmed.isEmpty()) {
            return false;
        }
        for (int i = 0; i < trimmed.length(); i++) {
            if (!Character.isDigit(trimmed.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    private static String joinOr(List<Integer> statuses) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < statuses.size(); i++) {
            if (i > 0) {
                sb.append(" or ");
            }
            sb.append(statuses.get(i));
        }
        return sb.toString();
    }

    private static Map<String, Object> mapOf(String k1, Object v1, String k2, Object v2) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put(k1, v1);
        out.put(k2, v2);
        return out;
    }
}
