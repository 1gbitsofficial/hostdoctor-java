package com.onegbits.hostdoctor.probe;

import com.onegbits.hostdoctor.Options;
import com.onegbits.hostdoctor.dns.Resolver;
import com.onegbits.hostdoctor.exception.TargetBlockedException;
import com.onegbits.hostdoctor.internal.HttpTransport;
import com.onegbits.hostdoctor.internal.RawHttpClient;
import com.onegbits.hostdoctor.report.CheckResult;
import com.onegbits.hostdoctor.report.Issue;
import com.onegbits.hostdoctor.report.IssueCode;
import com.onegbits.hostdoctor.report.Severity;
import com.onegbits.hostdoctor.target.TargetPolicy;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Redirect handling and the SSRF guard, driven through a scripted transport
 * so no network is involved and internal destinations can be simulated.
 */
class HttpProbeRedirectPolicyTest {

    /** Serves canned responses by URL and records what was actually requested. */
    private static final class ScriptedTransport implements HttpTransport {

        private final Map<String, RawHttpClient.Result> responses = new LinkedHashMap<>();
        private final List<String> requested = new ArrayList<>();
        private final List<String> pinnedIps = new ArrayList<>();

        ScriptedTransport redirect(String url, int status, String location) {
            responses.put(url, response(status, Map.of("location", location)));
            return this;
        }

        ScriptedTransport ok(String url) {
            responses.put(url, response(200, Map.of()));
            return this;
        }

        @Override
        public RawHttpClient.Result request(String url, Options options, String pinIp, boolean forceUnverified) {
            requested.add(url);
            pinnedIps.add(pinIp);
            RawHttpClient.Result result = responses.get(url);
            return result != null
                ? result
                : new RawHttpClient.RequestError("connection_refused", "no route scripted for " + url);
        }

        private static RawHttpClient.Response response(int status, Map<String, Object> headers) {
            return new RawHttpClient.Response(
                status,
                "HTTP/1.1",
                headers,
                false,
                0,
                true,
                new RawHttpClient.Timing(1.0, 2.0, null, 3.0, 4.0),
                "203.0.113.10"
            );
        }
    }

    private static final Options OPTIONS = Options.defaults();

    @Test
    void refusesARedirectIntoTheCloudMetadataService() {
        ScriptedTransport transport = new ScriptedTransport()
            .redirect("https://public.example/", 302, "http://169.254.169.254/latest/meta-data/");

        CheckResult result = probe(transport).run("https://public.example/", OPTIONS, new TargetPolicy(true));

        assertTrue(hasIssue(result, IssueCode.REDIRECT_BLOCKED));
        // The blocked hop was never requested.
        assertEquals(List.of("https://public.example/"), transport.requested);
    }

    @Test
    void refusesARedirectIntoLoopback() {
        ScriptedTransport transport = new ScriptedTransport()
            .redirect("https://public.example/", 302, "http://127.0.0.1:8080/admin");

        CheckResult result = probe(transport).run("https://public.example/", OPTIONS, new TargetPolicy(true));

        assertTrue(hasIssue(result, IssueCode.REDIRECT_BLOCKED));
        assertEquals(Severity.WARNING, issue(result, IssueCode.REDIRECT_BLOCKED).severity());
    }

    @Test
    void refusesARedirectIntoAPrivateRange() {
        ScriptedTransport transport = new ScriptedTransport()
            .redirect("https://public.example/", 301, "http://10.0.0.5/internal");

        assertTrue(hasIssue(
            probe(transport).run("https://public.example/", OPTIONS, new TargetPolicy(true)),
            IssueCode.REDIRECT_BLOCKED
        ));
    }

    @Test
    void followsThatSameRedirectWhenSafeModeIsOff() {
        ScriptedTransport transport = new ScriptedTransport()
            .redirect("https://public.example/", 302, "http://10.0.0.5/internal")
            .ok("http://10.0.0.5/internal");

        CheckResult result = probe(transport).run("https://public.example/", OPTIONS, new TargetPolicy(false));

        assertFalse(hasIssue(result, IssueCode.REDIRECT_BLOCKED));
        assertEquals(List.of("https://public.example/", "http://10.0.0.5/internal"), transport.requested);
        assertEquals("http://10.0.0.5/internal", result.data().get("final_url"));
    }

    @Test
    void aBlockedFirstHopIsAnErrorNotAFinding() {
        ScriptedTransport transport = new ScriptedTransport().ok("http://127.0.0.1/");

        assertThrows(
            TargetBlockedException.class,
            () -> probe(transport).run("http://127.0.0.1/", OPTIONS, new TargetPolicy(true))
        );
    }

    @Test
    void countsOnlyRedirectStatusesInTheChain() {
        ScriptedTransport transport = new ScriptedTransport()
            .redirect("http://public.example/", 301, "https://public.example/")
            .redirect("https://public.example/", 302, "https://www.public.example/")
            .ok("https://www.public.example/");

        CheckResult result = probe(transport).run("http://public.example/", OPTIONS, new TargetPolicy(false));

        @SuppressWarnings("unchecked")
        Map<String, Object> redirects = (Map<String, Object>) result.data().get("redirects");
        assertEquals(2, redirects.get("count"));
        assertEquals(false, redirects.get("loop"));
        assertEquals("https://www.public.example/", result.data().get("final_url"));
    }

    @Test
    void resolvesRelativeRedirectLocations() {
        ScriptedTransport transport = new ScriptedTransport()
            .redirect("https://public.example/a/b", 302, "../c")
            .ok("https://public.example/c");

        CheckResult result = probe(transport).run("https://public.example/a/b", OPTIONS, new TargetPolicy(false));

        assertEquals("https://public.example/c", result.data().get("final_url"));
    }

    @Test
    void reportsAFailedRedirectHopWithoutLosingTheChain() {
        ScriptedTransport transport = new ScriptedTransport()
            .redirect("https://public.example/", 302, "https://gone.example/");

        CheckResult result = probe(transport).run("https://public.example/", OPTIONS, new TargetPolicy(false));

        assertTrue(hasIssue(result, IssueCode.HTTP_UNREACHABLE));
        // The first hop still succeeded, so the report is not "unreachable".
        assertEquals(true, result.data().get("reachable"));
        assertEquals("https://public.example/", result.data().get("final_url"));
    }

    @Test
    void doesNotPinAnIpWhenSafeModeIsOff() {
        ScriptedTransport transport = new ScriptedTransport().ok("https://public.example/");

        probe(transport).run("https://public.example/", OPTIONS, new TargetPolicy(false));

        assertEquals(Collections.singletonList(null), transport.pinnedIps);
    }

    private static HttpProbe probe(HttpTransport transport) {
        return new HttpProbe(new Resolver(), transport);
    }

    private static boolean hasIssue(CheckResult result, String code) {
        return issue(result, code) != null;
    }

    private static Issue issue(CheckResult result, String code) {
        for (Issue issue : result.issues()) {
            if (issue.code().equals(code)) {
                return issue;
            }
        }
        return null;
    }
}
