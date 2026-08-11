package com.onegbits.hostdoctor.report;

/**
 * Stable, machine-readable issue codes. These are part of the public contract
 * shared by every HostDoctor implementation and must never change meaning.
 */
public final class IssueCode {

    public static final String DNS_RESOLUTION_FAILED = "DNS_RESOLUTION_FAILED";
    public static final String CONNECTION_TIMEOUT = "CONNECTION_TIMEOUT";
    public static final String CONNECTION_REFUSED = "CONNECTION_REFUSED";
    public static final String HTTP_UNREACHABLE = "HTTP_UNREACHABLE";
    public static final String HTTP_UNEXPECTED_STATUS = "HTTP_UNEXPECTED_STATUS";
    public static final String HTTP_TOO_SLOW = "HTTP_TOO_SLOW";
    public static final String REDIRECT_LOOP = "REDIRECT_LOOP";
    public static final String TOO_MANY_REDIRECTS = "TOO_MANY_REDIRECTS";
    public static final String REDIRECT_BLOCKED = "REDIRECT_BLOCKED";
    public static final String TLS_UNAVAILABLE = "TLS_UNAVAILABLE";
    public static final String TLS_INVALID = "TLS_INVALID";
    public static final String TLS_EXPIRED = "TLS_EXPIRED";
    public static final String TLS_EXPIRING_SOON = "TLS_EXPIRING_SOON";
    public static final String TLS_HOSTNAME_MISMATCH = "TLS_HOSTNAME_MISMATCH";
    public static final String IPV6_UNAVAILABLE = "IPV6_UNAVAILABLE";
    public static final String SECURITY_HEADER_MISSING = "SECURITY_HEADER_MISSING";

    private IssueCode() {
    }
}
