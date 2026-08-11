package com.onegbits.hostdoctor.report;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

public final class CheckResult {

    private final String name;
    private final Map<String, Object> data;
    private final List<Issue> issues;

    public CheckResult(String name, Map<String, Object> data) {
        this(name, data, List.of());
    }

    public CheckResult(String name, Map<String, Object> data, List<Issue> issues) {
        this.name = Objects.requireNonNull(name, "name");
        this.data = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNull(data, "data")));
        this.issues = List.copyOf(Objects.requireNonNull(issues, "issues"));
    }

    public String name() {
        return name;
    }

    public Map<String, Object> data() {
        return data;
    }

    public List<Issue> issues() {
        return issues;
    }
}
