package com.onegbits.hostdoctor.dns;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ResolverTest {

    private final Resolver resolver = new Resolver();

    @Test
    void returnsIpv4LiteralsWithoutALookup() {
        Resolved resolved = resolver.resolve("203.0.113.10");

        assertEquals(List.of("203.0.113.10"), resolved.ipv4());
        assertTrue(resolved.ipv6().isEmpty());
        assertEquals("203.0.113.10", resolved.first());
    }

    @Test
    void returnsIpv6LiteralsInCanonicalForm() {
        Resolved resolved = resolver.resolve("2001:0DB8:0000:0000:0000:0000:0000:0010");

        assertEquals(List.of("2001:db8::10"), resolved.ipv6());
        assertTrue(resolved.ipv4().isEmpty());
    }

    @Test
    void reportsAnEmptyResultForAHostThatDoesNotExist() {
        // .invalid is reserved by RFC 2606 and never resolves.
        Resolved resolved = resolver.resolve("hostdoctor-does-not-exist.invalid");

        assertTrue(resolved.isEmpty());
        assertNull(resolved.first());
    }

    @Test
    void mergesBothFamiliesIntoOneList() {
        Resolved resolved = new Resolved(List.of("203.0.113.10"), List.of("2001:db8::10"));

        assertEquals(List.of("203.0.113.10", "2001:db8::10"), resolved.all());
        assertEquals("203.0.113.10", resolved.first());
    }

    @Test
    void fallsBackToTheIpv6AddressWhenThereIsNoIpv4() {
        assertEquals("2001:db8::10", new Resolved(List.of(), List.of("2001:db8::10")).first());
    }

    @Test
    void literalsAndAnsweredQueriesCountAsDetermined() {
        assertTrue(resolver.resolve("203.0.113.10").ipv6Determined());
        assertTrue(new Resolved(List.of("1.2.3.4"), List.of()).ipv6Determined());
        assertFalse(new Resolved(List.of("1.2.3.4"), List.of(), false).ipv6Determined());
    }
}
