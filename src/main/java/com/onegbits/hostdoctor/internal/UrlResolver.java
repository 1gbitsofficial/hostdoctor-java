package com.onegbits.hostdoctor.internal;

import java.util.ArrayDeque;
import java.util.Deque;

public final class UrlResolver {

    private UrlResolver() {
    }

    /**
     * Resolves a redirect Location value against the URL it came from.
     * Returns null when the reference cannot be resolved.
     */
    public static String resolve(String base, String reference) {
        reference = reference.trim();
        if (reference.isEmpty()) {
            return null;
        }

        if (hasScheme(reference)) {
            return reference;
        }

        UrlParts parts = UrlParts.parse(base);
        if (parts == null) {
            return null;
        }

        String scheme = parts.scheme();
        String authority = parts.hostForUrl() + (parts.port() != null ? ":" + parts.port() : "");
        String origin = scheme + "://" + authority;
        String basePath = parts.pathAndQuery();
        int query = basePath.indexOf('?');
        if (query >= 0) {
            basePath = basePath.substring(0, query);
        }
        if (basePath.isEmpty()) {
            basePath = "/";
        }

        if (reference.startsWith("//")) {
            return scheme + ":" + reference;
        }

        if (reference.startsWith("/")) {
            return origin + removeDotSegments(reference);
        }

        if (reference.startsWith("?")) {
            return origin + basePath + reference;
        }

        if (reference.startsWith("#")) {
            return null;
        }

        int lastSlash = basePath.lastIndexOf('/');
        String directory = lastSlash >= 0 ? basePath.substring(0, lastSlash + 1) : "/";
        if (directory.isEmpty()) {
            directory = "/";
        }

        return origin + removeDotSegments(directory + reference);
    }

    /**
     * RFC 3986 absolute-reference test: a scheme followed by ':' before any
     * '/', '?' or '#'. Schemes without an authority count too, so a
     * {@code Location: javascript:...} stays recognizable as non-HTTP instead
     * of being resolved into a path on the current origin.
     */
    private static boolean hasScheme(String reference) {
        for (int i = 0; i < reference.length(); i++) {
            char c = reference.charAt(i);
            if (c == ':') {
                return i > 0;
            }
            if (c == '/' || c == '?' || c == '#') {
                return false;
            }
            boolean valid = i == 0
                ? Character.isLetter(c) && c < 128
                : (c < 128 && (Character.isLetterOrDigit(c) || c == '+' || c == '.' || c == '-'));
            if (!valid) {
                return false;
            }
        }
        return false;
    }

    private static String removeDotSegments(String path) {
        String query = "";
        int queryPos = path.indexOf('?');
        if (queryPos >= 0) {
            query = path.substring(queryPos);
            path = path.substring(0, queryPos);
        }

        Deque<String> output = new ArrayDeque<>();
        for (String segment : path.split("/", -1)) {
            if (segment.equals(".") || segment.isEmpty()) {
                continue;
            }
            if (segment.equals("..")) {
                output.pollLast();
                continue;
            }
            output.addLast(segment);
        }

        String normalized = "/" + String.join("/", output);
        if (path.endsWith("/") && !normalized.equals("/")) {
            normalized += "/";
        }

        return normalized + query;
    }
}
