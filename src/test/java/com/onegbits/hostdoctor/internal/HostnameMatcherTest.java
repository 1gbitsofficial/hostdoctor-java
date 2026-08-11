package com.onegbits.hostdoctor.internal;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HostnameMatcherTest {

    @Test
    void matchesExactSanEntry() {
        assertTrue(HostnameMatcher.matches("example.com", List.of("example.com"), List.of(), null));
    }

    @Test
    void isCaseInsensitive() {
        assertTrue(HostnameMatcher.matches("EXAMPLE.com", List.of("example.COM"), List.of(), null));
    }

    @Test
    void matchesLeftmostWildcardLabel() {
        assertTrue(HostnameMatcher.matches("api.example.com", List.of("*.example.com"), List.of(), null));
        assertFalse(HostnameMatcher.matches("example.com", List.of("*.example.com"), List.of(), null));
        assertFalse(HostnameMatcher.matches("a.b.example.com", List.of("*.example.com"), List.of(), null));
    }

    @Test
    void rejectsWildcardSpanningAPublicSuffix() {
        assertFalse(HostnameMatcher.matches("example.com", List.of("*.com"), List.of(), null));
    }

    @Test
    void rejectsPartialLabelWildcards() {
        assertFalse(HostnameMatcher.matches("api.example.com", List.of("ap*.example.com"), List.of(), null));
    }

    @Test
    void fallsBackToCommonNameOnlyWithoutDnsSans() {
        assertTrue(HostnameMatcher.matches("example.com", List.of(), List.of(), "example.com"));
        assertFalse(HostnameMatcher.matches("example.com", List.of("other.example"), List.of(), "example.com"));
    }

    @Test
    void matchesIpSans() {
        assertTrue(HostnameMatcher.matches("203.0.113.10", List.of(), List.of("203.0.113.10"), null));
        assertFalse(HostnameMatcher.matches("203.0.113.11", List.of(), List.of("203.0.113.10"), null));
    }

    @Test
    void matchesIpv6SansInAnyTextualForm() {
        assertTrue(HostnameMatcher.matches(
            "2001:db8::1",
            List.of(),
            List.of("2001:0db8:0000:0000:0000:0000:0000:0001"),
            null
        ));
    }

    @Test
    void ignoresTrailingDots() {
        assertTrue(HostnameMatcher.matches("example.com.", List.of("example.com"), List.of(), null));
    }

    @Test
    void doesNotMatchWithoutAnyNames() {
        assertFalse(HostnameMatcher.matches("example.com", List.of(), List.of(), null));
    }
}
