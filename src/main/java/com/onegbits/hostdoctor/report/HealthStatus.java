package com.onegbits.hostdoctor.report;

public enum HealthStatus {
    HEALTHY("healthy"),
    WARNING("warning"),
    DEGRADED("degraded"),
    CRITICAL("critical");

    private final String value;

    HealthStatus(String value) {
        this.value = value;
    }

    public String value() {
        return value;
    }

    public static HealthStatus fromScore(int score) {
        if (score >= 90) {
            return HEALTHY;
        }
        if (score >= 75) {
            return WARNING;
        }
        if (score >= 50) {
            return DEGRADED;
        }
        return CRITICAL;
    }
}
