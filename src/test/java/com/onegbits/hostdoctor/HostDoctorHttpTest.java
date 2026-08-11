package com.onegbits.hostdoctor;

import com.onegbits.hostdoctor.exception.TargetBlockedException;
import com.onegbits.hostdoctor.report.CheckResult;
import com.onegbits.hostdoctor.report.HealthStatus;
import com.onegbits.hostdoctor.report.IssueCode;
import com.onegbits.hostdoctor.report.Report;
import com.onegbits.hostdoctor.testing.LocalServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HostDoctorHttpTest {

    private LocalServer server;
    private HostDoctor doctor;

    @BeforeEach
    void setUp() throws IOException {
        server = LocalServer.start();
        doctor = new HostDoctor(Options.builder()
            .safeMode(false) // the test server lives on loopback
            .timeout(Duration.ofSeconds(10))
            .connectTimeout(Duration.ofSeconds(5))
            .build());
    }

    @AfterEach
    void tearDown() {
        server.close();
    }

    @Test
    void reportsAHealthyEndpoint() {
        server.route("/ok", 200, Map.of("Content-Type", "text/plain"), "pong");

        Report report = doctor.http(server.url("/ok"));
        CheckResult http = report.check("http");

        assertNotNull(http);
        assertEquals(true, http.data().get("reachable"));
        assertEquals(200, http.data().get("status_code"));
        assertEquals(true, http.data().get("status_ok"));
        assertEquals("HTTP/1.1", http.data().get("protocol"));
        assertEquals("text/plain", http.data().get("content_type"));
        assertEquals(4L, http.data().get("content_length"));
        assertTrue(report.issues().isEmpty());
        assertEquals(100, report.score());
        assertEquals(HealthStatus.HEALTHY, report.status());
    }

    @Test
    void recordsTimingBreakdown() {
        server.route("/ok", 200, Map.of(), "x");

        Report report = doctor.http(server.url("/ok"));

        @SuppressWarnings("unchecked")
        Map<String, Object> timing = (Map<String, Object>) report.check("http").data().get("timing");
        assertNotNull(timing.get("dns_ms"));
        assertNotNull(timing.get("ttfb_ms"));
        assertNotNull(timing.get("total_ms"));
        // No TLS on a plain-http hop.
        assertNull(timing.get("tls_handshake_ms"));
    }

    @Test
    void flagsAnUnexpectedServerError() {
        server.route("/boom", 500, Map.of(), "kaboom");

        Report report = doctor.http(server.url("/boom"));

        assertTrue(report.hasIssue(IssueCode.HTTP_UNEXPECTED_STATUS));
        assertEquals(false, report.check("http").data().get("status_ok"));
        assertEquals(80, report.score());
    }

    @Test
    void acceptsAnExplicitlyExpectedStatus() {
        server.route("/created", 201, Map.of(), "");

        Report accepted = doctor.http(server.url("/created"), o -> o.expectedStatus(200, 201));
        assertFalse(accepted.hasIssue(IssueCode.HTTP_UNEXPECTED_STATUS));
        assertEquals(List.of(200, 201), accepted.check("http").data().get("expected_status"));

        Report rejected = doctor.http(server.url("/created"), o -> o.expectedStatus(200));
        assertTrue(rejected.hasIssue(IssueCode.HTTP_UNEXPECTED_STATUS));
    }

    @Test
    void a404IsAWarningIssueWhileA500IsCritical() {
        server.route("/missing", 404, Map.of(), "");
        server.route("/broken", 500, Map.of(), "");

        assertEquals(HealthStatus.WARNING, doctor.http(server.url("/missing")).status());
        assertEquals(HealthStatus.WARNING, doctor.http(server.url("/broken")).status());
        assertEquals(
            com.onegbits.hostdoctor.report.Severity.WARNING,
            doctor.http(server.url("/missing")).issues().get(0).severity()
        );
        assertEquals(
            com.onegbits.hostdoctor.report.Severity.CRITICAL,
            doctor.http(server.url("/broken")).issues().get(0).severity()
        );
    }

    @Test
    void followsAndRecordsTheRedirectChain() {
        server.redirect("/a", 301, "/b");
        server.redirect("/b", 302, "/c");
        server.route("/c", 200, Map.of(), "done");

        Report report = doctor.redirects(server.url("/a"));
        CheckResult redirects = report.check("redirects");

        assertEquals(2, redirects.data().get("count"));
        assertEquals(false, redirects.data().get("loop"));
        assertEquals(server.url("/c"), redirects.data().get("final_url"));
        assertEquals(200, redirects.data().get("final_status"));

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> chain = (List<Map<String, Object>>) redirects.data().get("chain");
        assertEquals(3, chain.size());
        assertEquals(server.url("/a"), chain.get(0).get("url"));
        assertEquals(301, chain.get(0).get("status"));
        assertEquals(200, chain.get(2).get("status"));
    }

    @Test
    void detectsARedirectLoop() {
        server.redirect("/loop-a", 302, "/loop-b");
        server.redirect("/loop-b", 302, "/loop-a");

        Report report = doctor.redirects(server.url("/loop-a"));

        assertTrue(report.hasIssue(IssueCode.REDIRECT_LOOP));
        assertEquals(true, report.check("redirects").data().get("loop"));
    }

    @Test
    void stopsAfterTheRedirectLimit() {
        for (int i = 0; i < 12; i++) {
            server.redirect("/hop" + i, 302, "/hop" + (i + 1));
        }

        Report report = doctor.redirects(server.url("/hop0"), o -> o.maxRedirects(3));

        assertTrue(report.hasIssue(IssueCode.TOO_MANY_REDIRECTS));
    }

    @Test
    void doesNotFollowRedirectsToNonHttpSchemes() {
        server.redirect("/js", 302, "javascript:alert(1)");

        Report report = doctor.redirects(server.url("/js"));

        assertTrue(report.hasIssue(IssueCode.REDIRECT_BLOCKED));
    }

    @Test
    void reportsAnUnreachablePort() throws IOException {
        Report report = doctor.http("http://127.0.0.1:" + LocalServer.closedPort() + "/");

        assertTrue(report.hasIssue(IssueCode.HTTP_UNREACHABLE));
        assertEquals(false, report.check("http").data().get("reachable"));
        assertEquals(HealthStatus.WARNING, report.status());
    }

    @Test
    void analyzesSecurityHeadersOfTheFinalResponse() {
        server.route("/secure", 200, Map.of(
            "Content-Security-Policy", "default-src 'self'",
            "X-Content-Type-Options", "nosniff",
            "Referrer-Policy", "no-referrer",
            "Permissions-Policy", "geolocation=()",
            "X-Frame-Options", "DENY"
        ), "");

        Report report = doctor.security(server.url("/secure"));
        CheckResult security = report.check("security");

        assertNotNull(security);
        // HSTS is not applicable over plain http, so the rest is a full score.
        assertEquals(100, security.data().get("score"));
    }

    @Test
    void redactsCredentialsFromTheReport() {
        server.route("/private", 200, Map.of("Set-Cookie", "session=secret"), "");

        Report report = doctor.http(server.url("/private"), o -> o.header("Authorization", "Bearer super-secret"));
        String json = report.toJson();

        assertFalse(json.contains("super-secret"), json);
        assertFalse(json.contains("session=secret"), json);
        assertTrue(json.contains("[REDACTED]"));
    }

    @Test
    void capsTheBodyItReads() {
        String big = "x".repeat(200_000);
        server.route("/big", 200, Map.of(), big);

        Report report = doctor.http(server.url("/big"), o -> o.maxBodyBytes(1024));

        assertEquals(true, report.check("http").data().get("body_truncated"));
        assertEquals(true, report.check("http").data().get("reachable"));
    }

    @Test
    void headRequestsSkipTheBody() {
        server.route("/head", 200, Map.of("Content-Type", "text/plain"), "ignored");

        Report report = doctor.http(server.url("/head"), o -> o.method("HEAD"));

        assertEquals(200, report.check("http").data().get("status_code"));
    }

    @Test
    void flagsSlowResponses() {
        server.route("/slow", exchange -> {
            try {
                Thread.sleep(120);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            LocalServer.respond(exchange, 200, Map.of(), "slow");
        });

        Report report = doctor.http(server.url("/slow"), o -> o.slowResponseMs(50));

        assertTrue(report.hasIssue(IssueCode.HTTP_TOO_SLOW));
        assertEquals(90, report.score());
    }

    @Test
    void safeModeRefusesLoopbackTargets() {
        HostDoctor safe = new HostDoctor();

        assertThrows(TargetBlockedException.class, () -> safe.http(server.url("/ok")));
        assertThrows(TargetBlockedException.class, () -> safe.check("http://localhost/"));
        assertThrows(TargetBlockedException.class, () -> safe.port("127.0.0.1", 22));
    }

    @Test
    void reportCarriesTheSchemaEnvelope() {
        server.route("/ok", 200, Map.of(), "x");

        Report report = doctor.http(server.url("/ok"));
        Map<String, Object> map = report.toMap();

        assertEquals("1.0", map.get("version"));
        assertEquals("healthy", map.get("status"));
        assertEquals(100, map.get("score"));
        assertTrue(String.valueOf(map.get("started_at")).endsWith("Z"));
        assertNotNull(map.get("duration_ms"));
        assertTrue(map.get("checks") instanceof Map);
        assertTrue(map.get("issues") instanceof List);

        @SuppressWarnings("unchecked")
        Map<String, Object> metadata = (Map<String, Object>) map.get("metadata");
        assertEquals("hostdoctor-java", metadata.get("engine"));
        assertEquals(HostDoctor.VERSION, metadata.get("engine_version"));
        assertEquals(false, metadata.get("safe_mode"));
    }

    @Test
    void fullCheckOnAHostPortTarget() {
        Report report = doctor.check("127.0.0.1:" + server.port());

        assertNotNull(report.check("network"));
        assertNotNull(report.check("tcp"));
        assertEquals(HealthStatus.HEALTHY, report.status());
    }

    @Test
    void fullCheckOnAUrlRunsEveryStage() {
        server.route("/", 200, Map.of("X-Content-Type-Options", "nosniff"), "home");

        Report report = doctor.check(server.url("/"));

        assertNotNull(report.check("network"));
        assertNotNull(report.check("tcp"));
        assertNotNull(report.check("http"));
        assertNotNull(report.check("security"));
        assertNotNull(report.check("performance"));
    }

    @Test
    void portScanReportsOpenAndClosedPortsWithoutFailing() throws IOException {
        int closed = LocalServer.closedPort();

        Report report = doctor.ports("127.0.0.1", List.of(server.port(), closed));

        @SuppressWarnings("unchecked")
        Map<String, Object> ports = (Map<String, Object>) report.check("tcp").data().get("ports");
        assertEquals("open", status(ports, server.port()));
        assertEquals("closed", status(ports, closed));
        // A scan states facts; a closed port is not a failure.
        assertTrue(report.issues().isEmpty());
        assertEquals(100, report.score());
    }

    @Test
    void singlePortCheckFailsWhenThePortIsClosed() throws IOException {
        Report report = doctor.port("127.0.0.1", LocalServer.closedPort());

        assertTrue(report.hasIssue(IssueCode.CONNECTION_REFUSED));
        assertEquals(75, report.score());
    }

    @Test
    void singlePortCheckPassesWhenThePortIsOpen() {
        Report report = doctor.port("127.0.0.1", server.port());

        assertTrue(report.issues().isEmpty());
        assertEquals(HealthStatus.HEALTHY, report.status());
    }

    @SuppressWarnings("unchecked")
    private static String status(Map<String, Object> ports, int port) {
        Map<String, Object> entry = (Map<String, Object>) ports.get(String.valueOf(port));
        return entry == null ? null : String.valueOf(entry.get("status"));
    }
}
