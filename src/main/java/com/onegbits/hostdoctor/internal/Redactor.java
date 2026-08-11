package com.onegbits.hostdoctor.internal;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Ensures secrets never leak into reports or logs. Reports may travel far
 * (support tickets, CI logs), so redaction happens at the source.
 */
public final class Redactor {

    public static final String PLACEHOLDER = "[REDACTED]";

    private static final Set<String> SENSITIVE = Set.of(
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "api-key"
    );

    private Redactor() {
    }

    public static boolean isSensitive(String name) {
        return SENSITIVE.contains(name.toLowerCase(Locale.ROOT));
    }

    /** Header values are strings or lists of strings; sensitive ones are masked. */
    public static Map<String, Object> headers(Map<String, ?> headers) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (Map.Entry<String, ?> entry : headers.entrySet()) {
            Object value = entry.getValue();
            if (isSensitive(entry.getKey())) {
                if (value instanceof List<?> list) {
                    List<String> masked = new ArrayList<>();
                    for (int i = 0; i < list.size(); i++) {
                        masked.add(PLACEHOLDER);
                    }
                    out.put(entry.getKey(), masked);
                } else {
                    out.put(entry.getKey(), PLACEHOLDER);
                }
            } else {
                out.put(entry.getKey(), value);
            }
        }
        return out;
    }
}
