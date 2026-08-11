package com.onegbits.hostdoctor.report;

public enum Severity {
    INFO("info"),
    WARNING("warning"),
    CRITICAL("critical");

    private final String value;

    Severity(String value) {
        this.value = value;
    }

    public String value() {
        return value;
    }
}
