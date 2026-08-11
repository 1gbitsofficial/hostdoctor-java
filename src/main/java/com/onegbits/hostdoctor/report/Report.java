package com.onegbits.hostdoctor.report;

import com.onegbits.hostdoctor.internal.Json;
import com.onegbits.hostdoctor.target.Target;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

public final class Report {

    public static final String SCHEMA_VERSION = "1.0";

    private final Target target;
    private final HealthStatus status;
    private final int score;
    private final String startedAt;
    private final long durationMs;
    private final Map<String, CheckResult> checks;
    private final List<Issue> issues;
    private final Map<String, Object> metadata;

    public Report(
        Target target,
        HealthStatus status,
        int score,
        String startedAt,
        long durationMs,
        Map<String, CheckResult> checks,
        List<Issue> issues,
        Map<String, Object> metadata
    ) {
        this.target = Objects.requireNonNull(target, "target");
        this.status = Objects.requireNonNull(status, "status");
        this.score = score;
        this.startedAt = Objects.requireNonNull(startedAt, "startedAt");
        this.durationMs = durationMs;
        this.checks = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNull(checks, "checks")));
        this.issues = List.copyOf(Objects.requireNonNull(issues, "issues"));
        this.metadata = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNull(metadata, "metadata")));
    }

    public Target target() {
        return target;
    }

    public HealthStatus status() {
        return status;
    }

    public int score() {
        return score;
    }

    /** UTC start time in ISO-8601 format, e.g. 2026-08-10T12:34:56Z. */
    public String startedAt() {
        return startedAt;
    }

    public long durationMs() {
        return durationMs;
    }

    public Map<String, CheckResult> checks() {
        return checks;
    }

    public CheckResult check(String name) {
        return checks.get(name);
    }

    public List<Issue> issues() {
        return issues;
    }

    public Map<String, Object> metadata() {
        return metadata;
    }

    public boolean hasIssue(String code) {
        for (Issue issue : issues) {
            if (issue.code().equals(code)) {
                return true;
            }
        }
        return false;
    }

    public List<Issue> issuesForCheck(String check) {
        List<Issue> out = new ArrayList<>();
        for (Issue issue : issues) {
            if (check.equals(issue.check())) {
                out.add(issue);
            }
        }
        return out;
    }

    /** The most severe issue level present, or null when there are no issues. */
    public Severity worstSeverity() {
        Severity worst = null;
        for (Issue issue : issues) {
            if (issue.severity() == Severity.CRITICAL) {
                return Severity.CRITICAL;
            }
            if (issue.severity() == Severity.WARNING) {
                worst = Severity.WARNING;
            } else if (worst == null) {
                worst = Severity.INFO;
            }
        }
        return worst;
    }

    public Map<String, Object> toMap() {
        Map<String, Object> checkData = new LinkedHashMap<>();
        for (Map.Entry<String, CheckResult> entry : checks.entrySet()) {
            checkData.put(entry.getKey(), entry.getValue().data());
        }

        List<Map<String, Object>> issueList = new ArrayList<>();
        for (Issue issue : issues) {
            issueList.add(issue.toMap());
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("version", SCHEMA_VERSION);
        out.put("target", target.toMap());
        out.put("status", status.value());
        out.put("score", score);
        out.put("started_at", startedAt);
        out.put("duration_ms", durationMs);
        out.put("checks", checkData);
        out.put("issues", issueList);
        out.put("metadata", metadata);
        return out;
    }

    public String toJson() {
        return toJson(true);
    }

    public String toJson(boolean pretty) {
        return Json.write(toMap(), pretty);
    }
}
