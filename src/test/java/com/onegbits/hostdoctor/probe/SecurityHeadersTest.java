package com.onegbits.hostdoctor.probe;

import com.onegbits.hostdoctor.report.CheckResult;
import com.onegbits.hostdoctor.report.Issue;
import com.onegbits.hostdoctor.report.IssueCode;
import com.onegbits.hostdoctor.report.Severity;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SecurityHeadersTest {

    @Test
    void scoresAFullyConfiguredResponse() {
        Map<String, Object> headers = new LinkedHashMap<>();
        headers.put("strict-transport-security", "max-age=31536000");
        headers.put("content-security-policy", "default-src 'self'");
        headers.put("x-content-type-options", "nosniff");
        headers.put("referrer-policy", "no-referrer");
        headers.put("permissions-policy", "geolocation=()");
        headers.put("x-frame-options", "DENY");

        CheckResult result = SecurityHeaders.analyze(headers, true);

        assertEquals(100, result.data().get("score"));
        assertTrue(result.issues().isEmpty());
    }

    @Test
    void reportsMissingHeadersWithTheirWeight() {
        CheckResult result = SecurityHeaders.analyze(Map.of(), true);

        assertEquals(0, result.data().get("score"));
        assertEquals(6, result.issues().size());
        for (Issue issue : result.issues()) {
            assertEquals(IssueCode.SECURITY_HEADER_MISSING, issue.code());
            assertEquals("security", issue.check());
            assertTrue(issue.data().containsKey("penalty"));
        }
    }

    @Test
    void hstsIsNotApplicableWithoutTls() {
        CheckResult result = SecurityHeaders.analyze(Map.of(), false);

        @SuppressWarnings("unchecked")
        Map<String, Object> hsts = (Map<String, Object>) headers(result).get("strict_transport_security");
        assertNull(hsts.get("present"));
        assertEquals("not applicable without TLS", hsts.get("note"));

        // Only the five applicable headers are counted as issues.
        assertEquals(5, result.issues().size());
    }

    @Test
    void cspFrameAncestorsSupersedesXFrameOptions() {
        Map<String, Object> headers = Map.of("content-security-policy", "frame-ancestors 'none'");

        CheckResult result = SecurityHeaders.analyze(headers, false);

        @SuppressWarnings("unchecked")
        Map<String, Object> xfo = (Map<String, Object>) headers(result).get("x_frame_options");
        assertEquals(true, xfo.get("present"));
        assertEquals("covered by Content-Security-Policy frame-ancestors", xfo.get("note"));
    }

    @Test
    void missingCspIsAWarningAndMissingReferrerPolicyIsInfo() {
        Map<String, Object> headers = Map.of("x-content-type-options", "nosniff");

        CheckResult result = SecurityHeaders.analyze(headers, false);

        Severity csp = severityOfHeader(result, "Content-Security-Policy");
        Severity referrer = severityOfHeader(result, "Referrer-Policy");

        assertEquals(Severity.WARNING, csp);
        assertEquals(Severity.INFO, referrer);
    }

    @Test
    void recordsTheObservedHeaderValue() {
        CheckResult result = SecurityHeaders.analyze(Map.of("x-content-type-options", "nosniff"), false);

        @SuppressWarnings("unchecked")
        Map<String, Object> entry = (Map<String, Object>) headers(result).get("x_content_type_options");
        assertEquals(true, entry.get("present"));
        assertEquals("nosniff", entry.get("value"));
    }

    @Test
    void reportsMissingHeadersAsAbsent() {
        CheckResult result = SecurityHeaders.analyze(Map.of(), false);

        @SuppressWarnings("unchecked")
        Map<String, Object> entry = (Map<String, Object>) headers(result).get("content_security_policy");
        assertEquals(false, entry.get("present"));
        assertFalse(entry.containsKey("value"));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> headers(CheckResult result) {
        return (Map<String, Object>) result.data().get("headers");
    }

    private static Severity severityOfHeader(CheckResult result, String canonicalName) {
        for (Issue issue : result.issues()) {
            if (canonicalName.equals(issue.data().get("header"))) {
                return issue.severity();
            }
        }
        return null;
    }
}
