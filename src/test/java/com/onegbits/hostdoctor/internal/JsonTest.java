package com.onegbits.hostdoctor.internal;

import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JsonTest {

    @Test
    void writesScalars() {
        assertEquals("null", Json.write(null, false));
        assertEquals("true", Json.write(true, false));
        assertEquals("42", Json.write(42, false));
        assertEquals("\"x\"", Json.write("x", false));
    }

    @Test
    void writesWholeDoublesWithADecimalPoint() {
        assertEquals("1.0", Json.write(1.0d, false));
        assertEquals("18.4", Json.write(18.4d, false));
    }

    @Test
    void writesEmptyContainersInline() {
        assertEquals("{}", Json.write(Map.of(), true));
        assertEquals("[]", Json.write(List.of(), true));
    }

    @Test
    void escapesControlCharactersAndQuotes() {
        assertEquals("\"a\\\"b\"", Json.write("a\"b", false));
        assertEquals("\"a\\nb\"", Json.write("a\nb", false));
        assertEquals("\"a\\u0001b\"", Json.write("a" + (char) 1 + "b", false));
    }

    @Test
    void leavesSlashesAndUnicodeUnescaped() {
        assertEquals("\"https://example.com/\"", Json.write("https://example.com/", false));
        assertEquals("\"café\"", Json.write("café", false));
    }

    @Test
    void writesNestedStructures() {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("a", List.of(1, 2));
        root.put("b", Map.of("c", true));

        assertEquals("{\"a\":[1,2],\"b\":{\"c\":true}}", Json.write(root, false));
    }

    @Test
    void prettyPrintsWithFourSpaceIndent() {
        String json = Json.write(Map.of("a", 1), true);

        assertTrue(json.contains("\n    \"a\": 1"), json);
    }
}
