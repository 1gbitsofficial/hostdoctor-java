package com.onegbits.hostdoctor.scoring;

import com.onegbits.hostdoctor.report.HealthStatus;
import com.onegbits.hostdoctor.report.Issue;
import com.onegbits.hostdoctor.report.IssueCode;
import com.onegbits.hostdoctor.report.Severity;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScoreCalculatorTest {

    private final ScoreCalculator calculator = new ScoreCalculator();

    @Test
    void perfectScoreWithoutIssues() {
        assertEquals(100, calculator.score(List.of()));
        assertEquals(HealthStatus.HEALTHY, HealthStatus.fromScore(100));
    }

    @Test
    void deductsPerIssueCode() {
        assertEquals(80, calculator.score(List.of(issue(IssueCode.TLS_EXPIRED, Severity.CRITICAL))));
        assertEquals(95, calculator.score(List.of(issue(IssueCode.TLS_EXPIRING_SOON, Severity.WARNING))));
        assertEquals(90, calculator.score(List.of(issue(IssueCode.HTTP_TOO_SLOW, Severity.WARNING))));
        assertEquals(98, calculator.score(List.of(issue(IssueCode.IPV6_UNAVAILABLE, Severity.INFO))));
    }

    @Test
    void capsDeductionsAtTheCategoryWeight() {
        List<Issue> issues = List.of(
            issue(IssueCode.TLS_EXPIRED, Severity.CRITICAL),
            issue(IssueCode.TLS_HOSTNAME_MISMATCH, Severity.CRITICAL),
            issue(IssueCode.TLS_INVALID, Severity.CRITICAL)
        );

        // Three 20-point TLS issues still cost only the 20-point TLS weight.
        assertEquals(80, calculator.score(issues));
    }

    @Test
    void accumulatesAcrossCategories() {
        List<Issue> issues = List.of(
            issue(IssueCode.TLS_EXPIRED, Severity.CRITICAL),
            issue(IssueCode.HTTP_TOO_SLOW, Severity.WARNING),
            issue(IssueCode.IPV6_UNAVAILABLE, Severity.INFO)
        );

        assertEquals(68, calculator.score(issues));
    }

    @Test
    void neverGoesBelowZero() {
        List<Issue> issues = List.of(
            issue(IssueCode.DNS_RESOLUTION_FAILED, Severity.CRITICAL),
            issue(IssueCode.HTTP_UNREACHABLE, Severity.CRITICAL),
            issue(IssueCode.TLS_UNAVAILABLE, Severity.CRITICAL),
            issue(IssueCode.HTTP_TOO_SLOW, Severity.WARNING),
            issue(IssueCode.IPV6_UNAVAILABLE, Severity.INFO),
            issue(IssueCode.REDIRECT_LOOP, Severity.CRITICAL)
        );

        // 25 connectivity + 20 http + 20 tls + 10 performance + 2 ipv6 + 5 redirects
        assertEquals(18, calculator.score(issues));
    }

    @Test
    void perIssuePenaltyOverridesTheCodeDefault() {
        Issue issue = new Issue(
            IssueCode.SECURITY_HEADER_MISSING,
            Severity.WARNING,
            "CSP missing",
            "security",
            Map.of("penalty", 3)
        );

        assertEquals(97, calculator.score(List.of(issue)));
    }

    @Test
    void securityHeaderDeductionsAreCappedAtTheSecurityWeight() {
        List<Issue> issues = new ArrayList<>();
        for (int i = 0; i < 20; i++) {
            issues.add(new Issue(
                IssueCode.SECURITY_HEADER_MISSING,
                Severity.WARNING,
                "header " + i + " missing",
                "security",
                Map.of("penalty", 3)
            ));
        }

        assertEquals(90, calculator.score(issues));
    }

    @Test
    void unknownCodesFallBackToTheirSeverity() {
        assertEquals(90, calculator.score(List.of(issue("SOMETHING_NEW", Severity.CRITICAL))));
        assertEquals(95, calculator.score(List.of(issue("SOMETHING_NEW", Severity.WARNING))));
        assertEquals(99, calculator.score(List.of(issue("SOMETHING_NEW", Severity.INFO))));
    }

    @Test
    void customWeightScalesTheDeduction() {
        ScoreCalculator heavy = new ScoreCalculator(Map.of("tls", 30.0), Map.of());

        // 20-point TLS deduction scaled by 30/20 = 30 points.
        assertEquals(70, heavy.score(List.of(issue(IssueCode.TLS_EXPIRED, Severity.CRITICAL))));
    }

    @Test
    void zeroWeightDisablesACategory() {
        ScoreCalculator ignoresIpv6 = new ScoreCalculator(Map.of("ipv6", 0.0), Map.of());

        assertEquals(100, ignoresIpv6.score(List.of(issue(IssueCode.IPV6_UNAVAILABLE, Severity.INFO))));
    }

    @Test
    void customDeductionOverridesTheDefault() {
        ScoreCalculator strict = new ScoreCalculator(Map.of(), Map.of(IssueCode.IPV6_UNAVAILABLE, 5.0));

        assertEquals(95, strict.score(List.of(issue(IssueCode.IPV6_UNAVAILABLE, Severity.INFO))));
    }

    @Test
    void rejectsUnknownScoringCategory() {
        IllegalArgumentException e = assertThrows(
            IllegalArgumentException.class,
            () -> new ScoreCalculator(Map.of("bogus", 10.0), Map.of())
        );
        assertTrue(e.getMessage().contains("Unknown scoring category"));
    }

    @Test
    void rejectsNegativeWeight() {
        assertThrows(IllegalArgumentException.class, () -> new ScoreCalculator(Map.of("tls", -1.0), Map.of()));
    }

    @Test
    void mapsScoreToStatusBands() {
        assertEquals(HealthStatus.HEALTHY, HealthStatus.fromScore(90));
        assertEquals(HealthStatus.WARNING, HealthStatus.fromScore(89));
        assertEquals(HealthStatus.WARNING, HealthStatus.fromScore(75));
        assertEquals(HealthStatus.DEGRADED, HealthStatus.fromScore(74));
        assertEquals(HealthStatus.DEGRADED, HealthStatus.fromScore(50));
        assertEquals(HealthStatus.CRITICAL, HealthStatus.fromScore(49));
        assertEquals(HealthStatus.CRITICAL, HealthStatus.fromScore(0));
    }

    private static Issue issue(String code, Severity severity) {
        return new Issue(code, severity, code, "test");
    }
}
