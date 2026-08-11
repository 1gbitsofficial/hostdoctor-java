package com.onegbits.hostdoctor.internal;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

class UrlResolverTest {

    @Test
    void keepsAbsoluteReferences() {
        assertEquals(
            "https://other.example/x",
            UrlResolver.resolve("https://example.com/a/b", "https://other.example/x")
        );
    }

    @Test
    void resolvesProtocolRelativeReferences() {
        assertEquals(
            "https://other.example/x",
            UrlResolver.resolve("https://example.com/a/b", "//other.example/x")
        );
    }

    @Test
    void resolvesRootRelativeReferences() {
        assertEquals("https://example.com/x", UrlResolver.resolve("https://example.com/a/b", "/x"));
    }

    @Test
    void resolvesPathRelativeReferences() {
        assertEquals("https://example.com/a/x", UrlResolver.resolve("https://example.com/a/b", "x"));
        assertEquals("https://example.com/a/b/x", UrlResolver.resolve("https://example.com/a/b/", "x"));
    }

    @Test
    void resolvesDotSegments() {
        assertEquals("https://example.com/x", UrlResolver.resolve("https://example.com/a/b", "../x"));
        assertEquals("https://example.com/a/x", UrlResolver.resolve("https://example.com/a/b", "./x"));
    }

    @Test
    void keepsExplicitPort() {
        assertEquals("http://example.com:8080/x", UrlResolver.resolve("http://example.com:8080/a/b", "/x"));
    }

    @Test
    void resolvesQueryOnlyReferences() {
        assertEquals("https://example.com/a/b?q=1", UrlResolver.resolve("https://example.com/a/b?old=1", "?q=1"));
    }

    @Test
    void rejectsUnresolvableReferences() {
        assertNull(UrlResolver.resolve("https://example.com/a", "#top"));
        assertNull(UrlResolver.resolve("https://example.com/a", "   "));
        assertNull(UrlResolver.resolve("not a url", "/x"));
    }

    @Test
    void preservesNonHttpSchemeSoCallersCanRejectIt() {
        assertEquals("javascript:alert(1)", UrlResolver.resolve("https://example.com/a", "javascript:alert(1)"));
    }
}
