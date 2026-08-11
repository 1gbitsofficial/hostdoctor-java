package com.onegbits.hostdoctor.cli;

import com.onegbits.hostdoctor.HostDoctor;
import com.onegbits.hostdoctor.testing.LocalServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ApplicationTest {

    private ByteArrayOutputStream out;
    private ByteArrayOutputStream err;
    private Application app;
    private LocalServer server;

    @BeforeEach
    void setUp() throws IOException {
        out = new ByteArrayOutputStream();
        err = new ByteArrayOutputStream();
        app = new Application(
            new PrintStream(out, true, StandardCharsets.UTF_8),
            new PrintStream(err, true, StandardCharsets.UTF_8)
        );
        server = LocalServer.start();
    }

    @AfterEach
    void tearDown() {
        server.close();
    }

    @Test
    void printsUsageAndFailsWithoutACommand() {
        assertEquals(Application.EXIT_ERROR, app.run(new String[] {}));
        assertTrue(stdout().contains("HostDoctor - health checks"));
    }

    @Test
    void helpIsASuccessfulExit() {
        assertEquals(Application.EXIT_HEALTHY, app.run(new String[] {"--help"}));
        assertEquals(Application.EXIT_HEALTHY, app.run(new String[] {"-h"}));
        assertTrue(stdout().contains("Usage:"));
    }

    @Test
    void printsTheVersion() {
        assertEquals(Application.EXIT_HEALTHY, app.run(new String[] {"--version"}));
        assertTrue(stdout().contains("hostdoctor " + HostDoctor.VERSION));
    }

    @Test
    void rejectsAnUnknownCommand() {
        assertEquals(Application.EXIT_ERROR, app.run(new String[] {"diagnose", "example.com"}));
        assertTrue(stderr().contains("Unknown command 'diagnose'"));
    }

    @Test
    void rejectsAnUnknownFlag() {
        assertEquals(Application.EXIT_ERROR, app.run(new String[] {"check", "example.com", "--turbo"}));
        assertTrue(stderr().contains("Unknown flag '--turbo'"));
    }

    @Test
    void rejectsAMissingArgument() {
        assertEquals(Application.EXIT_ERROR, app.run(new String[] {"port", "example.com"}));
        assertTrue(stderr().contains("Missing argument"));
    }

    @Test
    void rejectsANonNumericPort() {
        assertEquals(Application.EXIT_ERROR, app.run(new String[] {"port", "example.com", "ssh"}));
        assertTrue(stderr().contains("must be a number"));
    }

    @Test
    void rejectsAMalformedExpectFlag() {
        assertEquals(Application.EXIT_ERROR, app.run(new String[] {"http", "https://example.com", "--expect=2xx"}));
        assertTrue(stderr().contains("Invalid status code '2xx'"));
    }

    @Test
    void rejectsANonNumericTimeout() {
        assertEquals(Application.EXIT_ERROR, app.run(new String[] {"check", "example.com", "--timeout=soon"}));
        assertTrue(stderr().contains("requires a numeric value"));
    }

    @Test
    void safeModeRefusesLoopbackAndExitsWithAnError() {
        assertEquals(Application.EXIT_ERROR, app.run(new String[] {"http", server.url("/")}));
        assertTrue(stderr().contains("blocked in safe mode"));
    }

    @Test
    void exitsHealthyForAHealthyEndpoint() {
        server.route("/ok", 200, Map.of(), "pong");

        int code = app.run(new String[] {"http", server.url("/ok"), "--no-safe-mode", "--ascii"});

        assertEquals(Application.EXIT_HEALTHY, code);
        String text = stdout();
        assertTrue(text.contains("HostDoctor"));
        assertTrue(text.contains("Score: 100/100"));
        assertTrue(text.contains("Status: Healthy"));
    }

    @Test
    void exitsWarningForAnUnexpectedStatus() {
        server.route("/missing", 404, Map.of(), "");

        int code = app.run(new String[] {"http", server.url("/missing"), "--no-safe-mode"});

        assertEquals(Application.EXIT_WARNING, code);
        assertTrue(stdout().contains("HTTP_UNEXPECTED_STATUS"));
    }

    @Test
    void exitsWarningWhenARequiredPortIsClosed() throws IOException {
        int closed = LocalServer.closedPort();

        int code = app.run(new String[] {"check", "127.0.0.1:" + closed, "--no-safe-mode", "--connect-timeout=2"});

        // One refused connection costs the full 25-point connectivity weight.
        assertEquals(Application.EXIT_WARNING, code);
        assertTrue(stdout().contains("CONNECTION_REFUSED"), stdout());
    }

    @Test
    void exitsCriticalWhenTheTargetDoesNotResolve() {
        // .invalid is reserved by RFC 2606 and never resolves.
        int code = app.run(new String[] {"check", "https://hostdoctor.invalid/", "--timeout=3"});

        assertEquals(Application.EXIT_CRITICAL, code);
        assertTrue(stdout().contains("DNS_RESOLUTION_FAILED"), stdout());
    }

    @Test
    void jsonOutputIsTheReportEnvelope() {
        server.route("/ok", 200, Map.of(), "pong");

        int code = app.run(new String[] {"http", server.url("/ok"), "--no-safe-mode", "--json"});

        assertEquals(Application.EXIT_HEALTHY, code);
        String json = stdout();
        assertTrue(json.contains("\"version\": \"1.0\""), json);
        assertTrue(json.contains("\"status\": \"healthy\""), json);
        assertTrue(json.contains("\"engine\": \"hostdoctor-java\""), json);
        assertTrue(json.contains("\"score\": 100"), json);
        // The human renderer must not leak into --json output.
        assertFalse(json.contains("Score:"), json);
    }

    @Test
    void asciiModeAvoidsUnicodeSymbols() {
        server.route("/ok", 200, Map.of(), "pong");

        app.run(new String[] {"http", server.url("/ok"), "--no-safe-mode", "--ascii"});

        String text = stdout();
        assertFalse(text.contains("✓"), text);
        assertTrue(text.contains("+"), text);
    }

    @Test
    void scansSeveralPortsFromOneArgument() throws IOException {
        int code = app.run(new String[] {
            "ports", "127.0.0.1", server.port() + "," + LocalServer.closedPort(), "--no-safe-mode", "--ascii"
        });

        assertEquals(Application.EXIT_HEALTHY, code);
        String text = stdout();
        assertTrue(text.contains("TCP :" + server.port()), text);
        assertTrue(text.contains("open"), text);
        assertTrue(text.contains("closed"), text);
    }

    @Test
    void renderersRedirectChain() {
        server.redirect("/a", 302, "/b");
        server.route("/b", 200, Map.of(), "done");

        app.run(new String[] {"redirects", server.url("/a"), "--no-safe-mode", "--ascii"});

        String text = stdout();
        assertTrue(text.contains("1 redirect"), text);
        assertTrue(text.contains("302"), text);
        assertTrue(text.contains(server.url("/b")), text);
    }

    private String stdout() {
        return out.toString(StandardCharsets.UTF_8);
    }

    private String stderr() {
        return err.toString(StandardCharsets.UTF_8);
    }
}
