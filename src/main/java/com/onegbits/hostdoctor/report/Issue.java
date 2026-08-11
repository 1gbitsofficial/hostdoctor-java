package com.onegbits.hostdoctor.report;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

public final class Issue {

    private final String code;
    private final Severity severity;
    private final String message;
    private final String check;
    private final Map<String, Object> data;

    public Issue(String code, Severity severity, String message) {
        this(code, severity, message, null, Map.of());
    }

    public Issue(String code, Severity severity, String message, String check) {
        this(code, severity, message, check, Map.of());
    }

    public Issue(String code, Severity severity, String message, String check, Map<String, Object> data) {
        this.code = Objects.requireNonNull(code, "code");
        this.severity = Objects.requireNonNull(severity, "severity");
        this.message = Objects.requireNonNull(message, "message");
        this.check = check;
        this.data = Collections.unmodifiableMap(new LinkedHashMap<>(Objects.requireNonNull(data, "data")));
    }

    public String code() {
        return code;
    }

    public Severity severity() {
        return severity;
    }

    public String message() {
        return message;
    }

    /** The check that produced this issue, or null. */
    public String check() {
        return check;
    }

    public Map<String, Object> data() {
        return data;
    }

    public Map<String, Object> toMap() {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("code", code);
        out.put("severity", severity.value());
        out.put("message", message);
        if (check != null) {
            out.put("check", check);
        }
        if (!data.isEmpty()) {
            out.put("data", data);
        }
        return out;
    }

    @Override
    public String toString() {
        return code + " (" + severity.value() + "): " + message;
    }
}
