package com.onegbits.hostdoctor.probe;

import com.onegbits.hostdoctor.Options;
import com.onegbits.hostdoctor.dns.Resolved;
import com.onegbits.hostdoctor.dns.Resolver;
import com.onegbits.hostdoctor.report.CheckResult;
import com.onegbits.hostdoctor.report.IssueCode;
import com.onegbits.hostdoctor.target.Target;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NetworkProbeTest {

    private static final Options OPTIONS = Options.defaults();

    @Test
    void reportsBothFamiliesForADualStackHost() {
        CheckResult result = probeWith(new Resolved(List.of("203.0.113.10"), List.of("2001:db8::10")));

        assertEquals(true, result.data().get("ipv4_available"));
        assertEquals(true, result.data().get("ipv6_available"));
        assertTrue(result.issues().isEmpty());
    }

    @Test
    void flagsAHostWithNoAaaaRecord() {
        CheckResult result = probeWith(new Resolved(List.of("203.0.113.10"), List.of()));

        assertEquals(false, result.data().get("ipv6_available"));
        assertEquals(1, result.issues().size());
        assertEquals(IssueCode.IPV6_UNAVAILABLE, result.issues().get(0).code());
    }

    @Test
    void staysSilentAboutIpv6WhenTheAaaaQueryWasNeverAnswered() {
        CheckResult result = probeWith(new Resolved(List.of("203.0.113.10"), List.of(), false));

        // An unanswered query is not evidence that the record is absent.
        assertFalse(hasIpv6Issue(result));
        assertEquals(false, result.data().get("ipv6_determined"));
    }

    @Test
    void omitsTheDeterminedFlagWhenDnsAnswered() {
        CheckResult result = probeWith(new Resolved(List.of("203.0.113.10"), List.of()));

        assertFalse(result.data().containsKey("ipv6_determined"));
    }

    @Test
    void reportsDnsFailureWhenNothingResolves() {
        CheckResult result = probeWith(new Resolved(List.of(), List.of()));

        assertEquals(1, result.issues().size());
        assertEquals(IssueCode.DNS_RESOLUTION_FAILED, result.issues().get(0).code());
        // A failed lookup must not also claim the host lacks IPv6.
        assertFalse(hasIpv6Issue(result));
    }

    @Test
    void treatsAnIpTargetAsAlreadyResolved() {
        CheckResult result = new NetworkProbe(new Resolver()).run(Target.parse("203.0.113.10"), OPTIONS);

        assertEquals(List.of("203.0.113.10"), result.data().get("ipv4"));
        assertEquals(List.of(), result.data().get("ipv6"));
        // No lookup happened, so no IPv6 claim is made either.
        assertTrue(result.issues().isEmpty());
    }

    private static CheckResult probeWith(Resolved resolved) {
        Resolver stub = new Resolver() {
            @Override
            public Resolved resolve(String host) {
                return resolved;
            }
        };
        return new NetworkProbe(stub).run(Target.parse("example.test"), OPTIONS);
    }

    private static boolean hasIpv6Issue(CheckResult result) {
        return result.issues().stream().anyMatch(i -> i.code().equals(IssueCode.IPV6_UNAVAILABLE));
    }
}
