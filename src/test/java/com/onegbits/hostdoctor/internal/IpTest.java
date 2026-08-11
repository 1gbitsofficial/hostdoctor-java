package com.onegbits.hostdoctor.internal;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IpTest {

    @ParameterizedTest
    @ValueSource(strings = {"0.0.0.0", "1.2.3.4", "127.0.0.1", "255.255.255.255", "203.0.113.10"})
    void acceptsValidIpv4(String ip) {
        assertTrue(Ip.isIpv4(ip));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "1.2.3", "1.2.3.4.5", "256.0.0.1", "1.2.3.256", "01.2.3.4", "1.2.3.04",
        "1.2.3.", ".1.2.3", "1.2.3.4 ", "a.b.c.d", "", "1.2.3.-4"
    })
    void rejectsInvalidIpv4(String ip) {
        assertFalse(Ip.isIpv4(ip));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "::", "::1", "2001:db8::10", "fe80::1", "2001:0db8:0000:0000:0000:0000:0000:0001",
        "::ffff:192.0.2.1", "64:ff9b::192.0.2.1", "2001:db8:0:0:1:0:0:1"
    })
    void acceptsValidIpv6(String ip) {
        assertTrue(Ip.isIpv6(ip), ip);
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "1.2.3.4", "2001:db8::10::1", "12345::", "fe80::1%eth0", "2001:db8:0:0:1:0:0:1:2", ":::", "gggg::"
    })
    void rejectsInvalidIpv6(String ip) {
        assertFalse(Ip.isIpv6(ip), ip);
    }

    @Test
    void ipv6RequiresEightGroupsWithoutCompression() {
        assertNull(Ip.parseIpv6("2001:db8:0:0:1:0:0"));
        assertTrue(Ip.isIpv6("2001:db8:0:0:1:0:0:1"));
    }

    @Test
    void canonicalizesIpv6ToRfc5952() {
        assertEquals("2001:db8::1", Ip.canonicalIpv6(Ip.parseIpv6("2001:0DB8:0000:0000:0000:0000:0000:0001")));
        assertEquals("::1", Ip.canonicalIpv6(Ip.parseIpv6("0:0:0:0:0:0:0:1")));
        assertEquals("::", Ip.canonicalIpv6(Ip.parseIpv6("::")));
        assertEquals("2001:db8:0:1:1:1:1:1", Ip.canonicalIpv6(Ip.parseIpv6("2001:db8:0:1:1:1:1:1")));
    }

    @Test
    void formatsIpv4() {
        assertEquals("203.0.113.10", Ip.formatIpv4(Ip.parseIpv4("203.0.113.10")));
    }
}
