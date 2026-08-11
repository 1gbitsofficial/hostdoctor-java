package com.onegbits.hostdoctor.internal;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;

public final class HostnameMatcher {

    private HostnameMatcher() {
    }

    /**
     * RFC 6125-style certificate hostname matching. SAN entries win; the
     * subject CN is only consulted when the certificate carries no DNS SANs.
     */
    public static boolean matches(String host, List<String> sanDns, List<String> sanIps, String cn) {
        host = stripTrailingDots(host.toLowerCase(Locale.ROOT));

        if (Ip.isIp(host)) {
            byte[] hostBinary = Ip.isIpv4(host) ? Ip.parseIpv4(host) : Ip.parseIpv6(host);
            for (String san : sanIps) {
                String candidate = san.trim();
                byte[] sanBinary = Ip.isIpv4(candidate) ? Ip.parseIpv4(candidate) : Ip.parseIpv6(candidate);
                if (sanBinary != null && Arrays.equals(sanBinary, hostBinary)) {
                    return true;
                }
            }
            return sanDns.isEmpty() && cn != null && cn.toLowerCase(Locale.ROOT).equals(host);
        }

        List<String> names = !sanDns.isEmpty() ? sanDns : (cn != null ? List.of(cn) : List.of());
        for (String pattern : names) {
            if (matchesPattern(host, stripTrailingDots(pattern.trim().toLowerCase(Locale.ROOT)))) {
                return true;
            }
        }
        return false;
    }

    private static boolean matchesPattern(String host, String pattern) {
        if (pattern.isEmpty()) {
            return false;
        }

        if (pattern.indexOf('*') < 0) {
            return host.equals(pattern);
        }

        // Only a full leftmost wildcard label is accepted (*.example.com),
        // and it must not span a public suffix (*.com is rejected).
        if (!pattern.startsWith("*.") || count(pattern, '*') != 1) {
            return false;
        }
        if (count(pattern, '.') < 2) {
            return false;
        }

        String suffix = pattern.substring(1); // ".example.com"
        if (!host.endsWith(suffix)) {
            return false;
        }

        String label = host.substring(0, host.length() - suffix.length());
        return !label.isEmpty() && label.indexOf('.') < 0;
    }

    private static String stripTrailingDots(String s) {
        int end = s.length();
        while (end > 0 && s.charAt(end - 1) == '.') {
            end--;
        }
        return s.substring(0, end);
    }

    private static int count(String s, char c) {
        int n = 0;
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) == c) {
                n++;
            }
        }
        return n;
    }
}
