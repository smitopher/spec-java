/*
 * Copyright 2026 Christopher Smith
 * SPDX-License-Identifier: Apache-2.0
 */
package io.github.smitopher.homemandate.json;

import java.util.ArrayList;
import java.util.List;

/**
 * Writes JSON, either in document order or in the canonical form of RFC 8785 (JCS).
 *
 * @author Christopher Smith - Initial contribution
 */
public final class JsonWriter {

    private JsonWriter() {
    }

    /**
     * Writes the JCS form: members sorted by the UTF-16 code units of their names, no white space, strings escaped as
     * RFC 8785 section 3.2.2.2 says.
     * <p>
     * Mandates and audit entries contain only integers (SPEC-v0 section 3.2), and an integer of magnitude at most 2^53
     * − 1 is written in decimal notation without fraction or exponent, which is what the ECMAScript number
     * serialization of RFC 8785 yields for it. Any other number is refused rather than serialized approximately.
     *
     * @throws IllegalArgumentException if the value contains a number that is not such an integer
     */
    public static String canonical(JsonValue v) {
        StringBuilder sb = new StringBuilder();
        write(sb, v, true);
        return sb.toString();
    }

    /** Writes the value compactly with members in their given order. Numbers keep their spelling. */
    public static String compact(JsonValue v) {
        StringBuilder sb = new StringBuilder();
        write(sb, v, false);
        return sb.toString();
    }

    private static void write(StringBuilder sb, JsonValue v, boolean canonical) {
        switch (v) {
            case JsonValue.JObject o -> {
                List<String> names = new ArrayList<>(o.members().keySet());
                if (canonical) {
                    // String.compareTo compares UTF-16 code units, the order RFC 8785 section 3.2.3 asks for.
                    names.sort(null);
                }
                sb.append('{');
                boolean first = true;
                for (String name : names) {
                    if (!first) {
                        sb.append(',');
                    }
                    first = false;
                    string(sb, name);
                    sb.append(':');
                    write(sb, o.members().get(name), canonical);
                }
                sb.append('}');
            }
            case JsonValue.JArray a -> {
                sb.append('[');
                for (int i = 0; i < a.items().size(); i++) {
                    if (i > 0) {
                        sb.append(',');
                    }
                    write(sb, a.items().get(i), canonical);
                }
                sb.append(']');
            }
            case JsonValue.JString s -> string(sb, s.value());
            case JsonValue.JNumber n -> {
                if (canonical) {
                    Long i = n.safeInteger();
                    if (i == null) {
                        throw new IllegalArgumentException("no canonical form for number " + n.text());
                    }
                    sb.append(i.longValue());
                } else {
                    sb.append(n.text());
                }
            }
            case JsonValue.JBool b -> sb.append(b.value());
            case JsonValue.JNull nul -> sb.append("null");
        }
    }

    private static void string(StringBuilder sb, String s) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
    }
}
