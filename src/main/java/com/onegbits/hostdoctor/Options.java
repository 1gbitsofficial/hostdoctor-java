package com.onegbits.hostdoctor;

import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Immutable configuration shared by every probe. Build once and reuse, or
 * derive a per-call variant via {@link HostDoctor} method overloads.
 */
public final class Options {

    public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(5);
    public static final int DEFAULT_MAX_REDIRECTS = 10;
    public static final long DEFAULT_MAX_BODY_BYTES = 1_048_576;
    public static final int DEFAULT_TLS_EXPIRY_WARNING_DAYS = 14;
    public static final long DEFAULT_SLOW_RESPONSE_MS = 2_000;

    private final Duration timeout;
    private final Duration connectTimeout;
    private final int retries;
    private final boolean safeMode;
    private final int maxRedirects;
    private final long maxBodyBytes;
    private final int tlsExpiryWarningDays;
    private final long slowResponseMs;
    private final List<Integer> expectedStatus;
    private final Map<String, String> headers;
    private final String method;
    private final boolean verifyTls;
    private final String userAgent;
    private final Map<String, Double> scoringWeights;
    private final Map<String, Double> scoringDeductions;
    private final List<Integer> ports;
    private final Path caFile;

    private Options(Builder builder) {
        this.timeout = requirePositive(builder.timeout, "timeout");
        this.connectTimeout = requirePositive(builder.connectTimeout, "connect timeout");
        this.retries = requireNonNegative(builder.retries, "retries");
        this.safeMode = builder.safeMode;
        this.maxRedirects = requireNonNegative(builder.maxRedirects, "max redirects");
        this.maxBodyBytes = requireNonNegative(builder.maxBodyBytes, "max body bytes");
        this.tlsExpiryWarningDays = requireNonNegative(builder.tlsExpiryWarningDays, "TLS expiry warning days");
        this.slowResponseMs = requireNonNegative(builder.slowResponseMs, "slow response threshold");
        this.expectedStatus = builder.expectedStatus == null ? null : List.copyOf(builder.expectedStatus);
        this.headers = Collections.unmodifiableMap(new LinkedHashMap<>(builder.headers));
        this.method = builder.method;
        this.verifyTls = builder.verifyTls;
        this.userAgent = builder.userAgent != null && !builder.userAgent.isEmpty()
            ? builder.userAgent
            : "HostDoctor/" + HostDoctor.VERSION + " (+https://github.com/1gbitsofficial/hostdoctor-java)";
        this.scoringWeights = Collections.unmodifiableMap(new LinkedHashMap<>(builder.scoringWeights));
        this.scoringDeductions = Collections.unmodifiableMap(new LinkedHashMap<>(builder.scoringDeductions));
        this.ports = List.copyOf(builder.ports);
        this.caFile = builder.caFile;
    }

    public static Options defaults() {
        return builder().build();
    }

    public static Builder builder() {
        return new Builder();
    }

    public Builder toBuilder() {
        Builder builder = new Builder();
        builder.timeout = timeout;
        builder.connectTimeout = connectTimeout;
        builder.retries = retries;
        builder.safeMode = safeMode;
        builder.maxRedirects = maxRedirects;
        builder.maxBodyBytes = maxBodyBytes;
        builder.tlsExpiryWarningDays = tlsExpiryWarningDays;
        builder.slowResponseMs = slowResponseMs;
        builder.expectedStatus = expectedStatus == null ? null : new ArrayList<>(expectedStatus);
        builder.headers = new LinkedHashMap<>(headers);
        builder.method = method;
        builder.verifyTls = verifyTls;
        builder.userAgent = userAgent;
        builder.scoringWeights = new LinkedHashMap<>(scoringWeights);
        builder.scoringDeductions = new LinkedHashMap<>(scoringDeductions);
        builder.ports = new ArrayList<>(ports);
        builder.caFile = caFile;
        return builder;
    }

    public Duration timeout() {
        return timeout;
    }

    public long timeoutMillis() {
        return timeout.toMillis();
    }

    public Duration connectTimeout() {
        return connectTimeout;
    }

    public long connectTimeoutMillis() {
        return connectTimeout.toMillis();
    }

    public int retries() {
        return retries;
    }

    public boolean safeMode() {
        return safeMode;
    }

    public int maxRedirects() {
        return maxRedirects;
    }

    public long maxBodyBytes() {
        return maxBodyBytes;
    }

    public int tlsExpiryWarningDays() {
        return tlsExpiryWarningDays;
    }

    public long slowResponseMs() {
        return slowResponseMs;
    }

    /** Accepted HTTP status codes, or null for "any non-error status". */
    public List<Integer> expectedStatus() {
        return expectedStatus;
    }

    public Map<String, String> headers() {
        return headers;
    }

    public String method() {
        return method;
    }

    public boolean verifyTls() {
        return verifyTls;
    }

    public String userAgent() {
        return userAgent;
    }

    public Map<String, Double> scoringWeights() {
        return scoringWeights;
    }

    public Map<String, Double> scoringDeductions() {
        return scoringDeductions;
    }

    /** Ports probed by a full check on a bare host target. */
    public List<Integer> ports() {
        return ports;
    }

    /** PEM bundle used instead of the JVM trust store, or null. */
    public Path caFile() {
        return caFile;
    }

    private static Duration requirePositive(Duration value, String name) {
        Objects.requireNonNull(value, name);
        if (value.isZero() || value.isNegative()) {
            throw new IllegalArgumentException("Option " + name + " must be greater than zero.");
        }
        return value;
    }

    private static int requireNonNegative(int value, String name) {
        if (value < 0) {
            throw new IllegalArgumentException("Option " + name + " must be a non-negative integer.");
        }
        return value;
    }

    private static long requireNonNegative(long value, String name) {
        if (value < 0) {
            throw new IllegalArgumentException("Option " + name + " must be a non-negative integer.");
        }
        return value;
    }

    public static final class Builder {

        private Duration timeout = DEFAULT_TIMEOUT;
        private Duration connectTimeout = DEFAULT_TIMEOUT;
        private int retries = 0;
        private boolean safeMode = true;
        private int maxRedirects = DEFAULT_MAX_REDIRECTS;
        private long maxBodyBytes = DEFAULT_MAX_BODY_BYTES;
        private int tlsExpiryWarningDays = DEFAULT_TLS_EXPIRY_WARNING_DAYS;
        private long slowResponseMs = DEFAULT_SLOW_RESPONSE_MS;
        private List<Integer> expectedStatus = null;
        private Map<String, String> headers = new LinkedHashMap<>();
        private String method = "GET";
        private boolean verifyTls = true;
        private String userAgent = null;
        private Map<String, Double> scoringWeights = new LinkedHashMap<>();
        private Map<String, Double> scoringDeductions = new LinkedHashMap<>();
        private List<Integer> ports = new ArrayList<>(List.of(80, 443));
        private Path caFile = null;

        private Builder() {
        }

        public Builder timeout(Duration timeout) {
            this.timeout = timeout;
            return this;
        }

        public Builder connectTimeout(Duration connectTimeout) {
            this.connectTimeout = connectTimeout;
            return this;
        }

        /** Extra attempts after a timeout. Other failures are never retried. */
        public Builder retries(int retries) {
            this.retries = retries;
            return this;
        }

        /**
         * The SSRF guard. On by default: loopback, link-local, private and
         * other special-purpose targets are refused, including targets that
         * only become internal after DNS resolution or an HTTP redirect.
         */
        public Builder safeMode(boolean safeMode) {
            this.safeMode = safeMode;
            return this;
        }

        public Builder maxRedirects(int maxRedirects) {
            this.maxRedirects = maxRedirects;
            return this;
        }

        /** Response body read cap in bytes; 0 disables the cap. */
        public Builder maxBodyBytes(long maxBodyBytes) {
            this.maxBodyBytes = maxBodyBytes;
            return this;
        }

        public Builder tlsExpiryWarningDays(int days) {
            this.tlsExpiryWarningDays = days;
            return this;
        }

        public Builder slowResponseMs(long slowResponseMs) {
            this.slowResponseMs = slowResponseMs;
            return this;
        }

        /** Accepted HTTP status codes; anything else raises HTTP_UNEXPECTED_STATUS. */
        public Builder expectedStatus(int... statuses) {
            if (statuses.length == 0) {
                throw new IllegalArgumentException("Expected status requires at least one status code.");
            }
            LinkedHashSet<Integer> out = new LinkedHashSet<>();
            for (int status : statuses) {
                if (status < 100 || status > 599) {
                    throw new IllegalArgumentException("Expected status entries must be HTTP status codes (100-599).");
                }
                out.add(status);
            }
            this.expectedStatus = new ArrayList<>(out);
            return this;
        }

        public Builder clearExpectedStatus() {
            this.expectedStatus = null;
            return this;
        }

        public Builder header(String name, String value) {
            Objects.requireNonNull(name, "name");
            Objects.requireNonNull(value, "value");
            if (name.isEmpty()) {
                throw new IllegalArgumentException("Header names must not be empty.");
            }
            this.headers.put(name, value);
            return this;
        }

        public Builder headers(Map<String, String> headers) {
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                header(entry.getKey(), entry.getValue());
            }
            return this;
        }

        /** HTTP request method: GET (default) or HEAD. */
        public Builder method(String method) {
            String normalized = Objects.requireNonNull(method, "method").toUpperCase(Locale.ROOT);
            if (!normalized.equals("GET") && !normalized.equals("HEAD")) {
                throw new IllegalArgumentException("Unsupported method '" + normalized + "'. Supported: GET, HEAD.");
            }
            this.method = normalized;
            return this;
        }

        public Builder verifyTls(boolean verifyTls) {
            this.verifyTls = verifyTls;
            return this;
        }

        public Builder userAgent(String userAgent) {
            this.userAgent = userAgent;
            return this;
        }

        /**
         * Overrides the weight of a scoring category (connectivity, http, tls,
         * performance, security, ipv6, redirects). Deductions in that category
         * scale with the new weight.
         */
        public Builder scoringWeight(String category, double weight) {
            if (weight < 0) {
                throw new IllegalArgumentException("Scoring weight for '" + category + "' must be a non-negative number.");
            }
            this.scoringWeights.put(category, weight);
            return this;
        }

        /** Overrides the points deducted for a specific issue code. */
        public Builder scoringDeduction(String issueCode, double points) {
            if (points < 0) {
                throw new IllegalArgumentException("Scoring deduction for '" + issueCode + "' must be a non-negative number.");
            }
            this.scoringDeductions.put(issueCode, points);
            return this;
        }

        /** Ports probed by a full check on a bare host target (default: 80, 443). */
        public Builder ports(int... ports) {
            if (ports.length == 0) {
                throw new IllegalArgumentException("At least one port is required.");
            }
            LinkedHashSet<Integer> out = new LinkedHashSet<>();
            for (int port : ports) {
                if (port < 1 || port > 65535) {
                    throw new IllegalArgumentException("Port entries must be integers between 1 and 65535.");
                }
                out.add(port);
            }
            this.ports = new ArrayList<>(out);
            return this;
        }

        /** PEM certificate bundle to trust instead of the JVM trust store. */
        public Builder caFile(Path caFile) {
            this.caFile = caFile;
            return this;
        }

        public Options build() {
            return new Options(this);
        }
    }
}
