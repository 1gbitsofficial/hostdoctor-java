package com.onegbits.hostdoctor.internal;

import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RedactorTest {

    @Test
    void masksCredentialHeaders() {
        Map<String, Object> headers = new LinkedHashMap<>();
        headers.put("authorization", "Bearer secret-token");
        headers.put("cookie", "session=abc");
        headers.put("server", "nginx");

        Map<String, Object> redacted = Redactor.headers(headers);

        assertEquals(Redactor.PLACEHOLDER, redacted.get("authorization"));
        assertEquals(Redactor.PLACEHOLDER, redacted.get("cookie"));
        assertEquals("nginx", redacted.get("server"));
    }

    @Test
    void masksEveryValueOfARepeatedHeader() {
        Map<String, Object> headers = new LinkedHashMap<>();
        headers.put("set-cookie", List.of("a=1", "b=2"));

        assertEquals(List.of(Redactor.PLACEHOLDER, Redactor.PLACEHOLDER), Redactor.headers(headers).get("set-cookie"));
    }

    @Test
    void recognizesSensitiveNamesRegardlessOfCase() {
        assertTrue(Redactor.isSensitive("Authorization"));
        assertTrue(Redactor.isSensitive("X-API-KEY"));
        assertFalse(Redactor.isSensitive("content-type"));
    }
}
