package com.onegbits.hostdoctor.internal;

import java.util.Locale;

/**
 * Lenient URL decomposition for probing, tolerant like PHP's parse_url.
 * Returns null instead of throwing so redirect targets can be skipped
 * gracefully.
 */
public final class UrlParts {

    private final String scheme;
    private final String host;
    private final Integer port;
    private final String pathAndQuery;

    private UrlParts(String scheme, String host, Integer port, String pathAndQuery) {
        this.scheme = scheme;
        this.host = host;
        this.port = port;
        this.pathAndQuery = pathAndQuery;
    }

    public static UrlParts parse(String url) {
        int schemeEnd = url.indexOf("://");
        if (schemeEnd <= 0) {
            return null;
        }
        String scheme = url.substring(0, schemeEnd).toLowerCase(Locale.ROOT);

        String rest = url.substring(schemeEnd + 3);
        int authorityEnd = rest.length();
        for (int i = 0; i < rest.length(); i++) {
            char c = rest.charAt(i);
            if (c == '/' || c == '?' || c == '#') {
                authorityEnd = i;
                break;
            }
        }
        String authority = rest.substring(0, authorityEnd);
        String remainder = rest.substring(authorityEnd);

        int at = authority.lastIndexOf('@');
        if (at >= 0) {
            authority = authority.substring(at + 1);
        }
        if (authority.isEmpty()) {
            return null;
        }

        String host;
        Integer port = null;
        if (authority.charAt(0) == '[') {
            int close = authority.indexOf(']');
            if (close < 0) {
                return null;
            }
            host = authority.substring(1, close);
            String after = authority.substring(close + 1);
            if (!after.isEmpty()) {
                if (after.charAt(0) != ':' || after.length() == 1) {
                    return null;
                }
                port = parsePort(after.substring(1));
                if (port == null) {
                    return null;
                }
            }
        } else {
            int colon = authority.lastIndexOf(':');
            if (colon >= 0) {
                port = parsePort(authority.substring(colon + 1));
                if (port == null) {
                    return null;
                }
                host = authority.substring(0, colon);
            } else {
                host = authority;
            }
        }
        if (host.isEmpty()) {
            return null;
        }
        host = host.toLowerCase(Locale.ROOT);

        int fragment = remainder.indexOf('#');
        if (fragment >= 0) {
            remainder = remainder.substring(0, fragment);
        }
        String pathAndQuery = remainder.isEmpty() || remainder.charAt(0) == '?'
            ? "/" + remainder
            : remainder;

        return new UrlParts(scheme, host, port, pathAndQuery);
    }

    private static Integer parsePort(String s) {
        if (s.isEmpty() || s.length() > 5) {
            return null;
        }
        for (int i = 0; i < s.length(); i++) {
            if (!Character.isDigit(s.charAt(i))) {
                return null;
            }
        }
        int port = Integer.parseInt(s);
        return port >= 1 && port <= 65535 ? port : null;
    }

    public String scheme() {
        return scheme;
    }

    /** Lowercase host, brackets stripped for IPv6 literals. */
    public String host() {
        return host;
    }

    /** Explicit port or null. */
    public Integer port() {
        return port;
    }

    public int effectivePort() {
        if (port != null) {
            return port;
        }
        return "https".equals(scheme) ? 443 : 80;
    }

    /** Path plus query, always starting with '/'. */
    public String pathAndQuery() {
        return pathAndQuery;
    }

    /** Host formatted for use inside a URL (IPv6 literals get brackets). */
    public String hostForUrl() {
        return host.indexOf(':') >= 0 ? "[" + host + "]" : host;
    }
}
