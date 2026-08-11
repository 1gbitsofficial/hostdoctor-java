package com.onegbits.hostdoctor;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.onegbits.hostdoctor.report.HealthStatus;
import com.onegbits.hostdoctor.report.Issue;
import com.onegbits.hostdoctor.report.IssueCode;
import com.onegbits.hostdoctor.report.Report;
import com.onegbits.hostdoctor.report.Severity;
import com.onegbits.hostdoctor.scoring.ScoreCalculator;
import com.onegbits.hostdoctor.testing.LocalServer;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pins this SDK to the cross-language HostDoctor contract vendored in
 * {@code spec/}. Those files are copied verbatim from the reference package;
 * if the contract changes, copy them again and let these tests say what broke.
 * Without this, the language ports drift apart one small "improvement" at a
 * time.
 */
class SpecConformanceTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private static JsonNode spec(String name) throws IOException {
        try (InputStream in = SpecConformanceTest.class.getResourceAsStream("/spec/" + name)) {
            assertNotNull(in, "spec/" + name + " is missing from the test classpath");
            return MAPPER.readTree(in);
        }
    }

    @Test
    void implementsExactlyTheCanonicalIssueCodes() throws IOException {
        Set<String> fromSpec = new TreeSet<>();
        for (JsonNode issue : spec("issues.json").get("issues")) {
            fromSpec.add(issue.get("code").asText());
        }

        assertEquals(fromSpec, new TreeSet<>(declaredIssueCodes()));
    }

    @Test
    void assignsEveryCodeToItsSpecifiedCategory() throws IOException {
        for (JsonNode issue : spec("issues.json").get("issues")) {
            String code = issue.get("code").asText();
            assertEquals(
                issue.get("category").asText(),
                ScoreCalculator.CATEGORY_BY_CODE.get(code),
                "category for " + code
            );
        }
    }

    @Test
    void usesTheSpecifiedCategoryWeights() throws IOException {
        JsonNode weights = spec("scoring.json").get("weights");

        Set<String> names = new TreeSet<>();
        for (Iterator<String> it = weights.fieldNames(); it.hasNext(); ) {
            String name = it.next();
            names.add(name);
            assertEquals(
                weights.get(name).asDouble(),
                ScoreCalculator.DEFAULT_WEIGHTS.get(name),
                "weight for " + name
            );
        }

        assertEquals(names, new TreeSet<>(ScoreCalculator.DEFAULT_WEIGHTS.keySet()));
        assertEquals(100.0, ScoreCalculator.DEFAULT_WEIGHTS.values().stream().mapToDouble(Double::doubleValue).sum());
    }

    @Test
    void usesTheSpecifiedDeductions() throws IOException {
        JsonNode deductions = spec("scoring.json").get("deductions");

        for (Iterator<String> it = deductions.fieldNames(); it.hasNext(); ) {
            String code = it.next();
            JsonNode value = deductions.get(code);
            if (!value.isNumber()) {
                // SECURITY_HEADER_MISSING carries its penalty per issue instead.
                continue;
            }
            assertEquals(value.asDouble(), ScoreCalculator.DEFAULT_DEDUCTIONS.get(code), "deduction for " + code);
        }
    }

    @Test
    void carriesTheSecurityHeaderPenaltyOnTheIssueItself() {
        // The spec says CSP/HSTS cost 3 and the rest 1, carried in issue data.
        Issue csp = new Issue(
            IssueCode.SECURITY_HEADER_MISSING, Severity.WARNING, "x", "security", Map.of("penalty", 3)
        );
        Issue other = new Issue(
            IssueCode.SECURITY_HEADER_MISSING, Severity.INFO, "x", "security", Map.of("penalty", 1)
        );

        assertEquals(97, new ScoreCalculator().score(List.of(csp)));
        assertEquals(99, new ScoreCalculator().score(List.of(other)));
    }

    @Test
    void usesTheSpecifiedStatusThresholds() throws IOException {
        JsonNode thresholds = spec("scoring.json").get("thresholds");

        assertEquals(HealthStatus.HEALTHY, HealthStatus.fromScore(thresholds.get("healthy").asInt()));
        assertEquals(HealthStatus.WARNING, HealthStatus.fromScore(thresholds.get("healthy").asInt() - 1));
        assertEquals(HealthStatus.WARNING, HealthStatus.fromScore(thresholds.get("warning").asInt()));
        assertEquals(HealthStatus.DEGRADED, HealthStatus.fromScore(thresholds.get("warning").asInt() - 1));
        assertEquals(HealthStatus.DEGRADED, HealthStatus.fromScore(thresholds.get("degraded").asInt()));
        assertEquals(HealthStatus.CRITICAL, HealthStatus.fromScore(thresholds.get("degraded").asInt() - 1));
        assertEquals(HealthStatus.CRITICAL, HealthStatus.fromScore(thresholds.get("critical").asInt()));
    }

    @Test
    void usesTheSpecifiedUnknownCodeFallback() throws IOException {
        JsonNode fallback = spec("scoring.json").get("unknown_code_fallback");
        ScoreCalculator calculator = new ScoreCalculator();

        assertEquals(
            100 - fallback.get("critical").asInt(),
            calculator.score(List.of(new Issue("NOT_IN_SPEC", Severity.CRITICAL, "x")))
        );
        assertEquals(
            100 - fallback.get("warning").asInt(),
            calculator.score(List.of(new Issue("NOT_IN_SPEC", Severity.WARNING, "x")))
        );
        assertEquals(
            100 - fallback.get("info").asInt(),
            calculator.score(List.of(new Issue("NOT_IN_SPEC", Severity.INFO, "x")))
        );
    }

    @Test
    void producesAReportWithEveryRequiredRootKey() throws IOException {
        JsonNode schema = spec("report.schema.json");
        JsonNode report = MAPPER.readTree(sampleReport().toJson());

        for (JsonNode required : schema.get("required")) {
            assertTrue(report.has(required.asText()), "report is missing required key " + required.asText());
        }

        assertEquals(
            schema.get("properties").get("version").get("const").asText(),
            report.get("version").asText()
        );
    }

    @Test
    void producesATargetObjectWithEveryRequiredKey() throws IOException {
        JsonNode targetSchema = spec("report.schema.json").get("properties").get("target");
        JsonNode target = MAPPER.readTree(sampleReport().toJson()).get("target");

        for (JsonNode required : targetSchema.get("required")) {
            assertTrue(target.has(required.asText()), "target is missing required key " + required.asText());
        }
        assertTrue(enumValues(targetSchema.get("properties").get("type")).contains(target.get("type").asText()));
    }

    @Test
    void emitsOnlyStatusAndSeverityValuesTheSchemaAllows() throws IOException {
        JsonNode schema = spec("report.schema.json");
        Set<String> statuses = enumValues(schema.get("properties").get("status"));
        Set<String> severities = enumValues(
            schema.get("properties").get("issues").get("items").get("properties").get("severity")
        );

        Set<String> declaredStatuses = new HashSet<>();
        for (HealthStatus status : HealthStatus.values()) {
            declaredStatuses.add(status.value());
        }
        Set<String> declaredSeverities = new HashSet<>();
        for (Severity severity : Severity.values()) {
            declaredSeverities.add(severity.value());
        }

        assertEquals(statuses, declaredStatuses);
        assertEquals(severities, declaredSeverities);
    }

    @Test
    void reportsScoreAndDurationAsIntegers() throws IOException {
        JsonNode report = MAPPER.readTree(sampleReport().toJson());

        assertTrue(report.get("score").isIntegralNumber(), "score must be an integer");
        assertTrue(report.get("duration_ms").isIntegralNumber(), "duration_ms must be an integer");
        assertTrue(report.get("issues").isArray(), "issues must always be an array");
        assertTrue(report.get("checks").isObject(), "checks must always be an object");
    }

    private static Report sampleReport() {
        try (LocalServer server = LocalServer.start()) {
            server.route("/ok", 200, Map.of("X-Content-Type-Options", "nosniff"), "ok");
            HostDoctor doctor = new HostDoctor(Options.builder()
                .safeMode(false)
                .timeout(Duration.ofSeconds(10))
                .build());
            return doctor.check(server.url("/ok"));
        } catch (IOException e) {
            throw new AssertionError("could not start the local test server", e);
        }
    }

    private static Set<String> enumValues(JsonNode node) {
        Set<String> values = new HashSet<>();
        for (JsonNode value : node.get("enum")) {
            values.add(value.asText());
        }
        return values;
    }

    private static List<String> declaredIssueCodes() {
        List<String> codes = new ArrayList<>();
        for (Field field : IssueCode.class.getDeclaredFields()) {
            if (Modifier.isPublic(field.getModifiers()) && Modifier.isStatic(field.getModifiers())) {
                try {
                    codes.add((String) field.get(null));
                } catch (IllegalAccessException e) {
                    throw new AssertionError(e);
                }
            }
        }
        return codes;
    }
}
