/*
 * Copyright 2026 Christopher Smith
 * SPDX-License-Identifier: Apache-2.0
 */
package io.github.smitopher.homemandate.json;

import java.math.BigDecimal;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A JSON parser (RFC 8259) that rejects instead of repairing.
 * <p>
 * In {@linkplain #strict strict} mode it also enforces I-JSON (RFC 7493) as SPEC-v0 section 3.1 item 1 asks: no lone
 * surrogates and no noncharacters in member names or strings, written directly or as an escape, and a nesting depth of
 * at most 32. Duplicate member names are rejected in both modes. Lenient mode is for test material and harness
 * requests, which carry such documents inside strings.
 *
 * @author Christopher Smith - Initial contribution
 */
public final class JsonParser {

    /** Greatest nesting depth of a mandate (SPEC-v0 section 3.1). */
    public static final int MAX_STRICT_DEPTH = 32;
    private static final int MAX_LENIENT_DEPTH = 512;

    private final String text;
    private final boolean strict;
    private final boolean allowNoncharacters;
    private final Map<JsonValue, int[]> spans;
    private int pos;

    private JsonParser(String text, boolean strict, Map<JsonValue, int[]> spans) {
        this(text, strict, false, spans);
    }

    private JsonParser(String text, boolean strict, boolean allowNoncharacters, Map<JsonValue, int[]> spans) {
        this.text = text;
        this.strict = strict;
        this.allowNoncharacters = allowNoncharacters;
        this.spans = spans;
    }

    /** Parses a document as I-JSON with the depth limit of a mandate. */
    public static JsonValue strict(String text) throws JsonException {
        return new JsonParser(text, true, null).document();
    }

    /** Decodes the bytes as UTF-8, rejecting malformed sequences, and parses them as {@link #strict(String)}. */
    public static JsonValue strict(byte[] utf8) throws JsonException {
        return strict(decodeUtf8(utf8));
    }

    /**
     * Parses as {@link #strict(byte[])} but lets noncharacters through. SPEC-v0 section 4.3 step 1 attributes an
     * invalid stored document to the agent and principal it names, and a noncharacter alone does not stop that.
     */
    public static JsonValue strictAllowingNoncharacters(byte[] utf8) throws JsonException {
        return new JsonParser(decodeUtf8(utf8), true, true, null).document();
    }

    /** Parses a document without the I-JSON checks; duplicate member names are still rejected. */
    public static JsonValue lenient(String text) throws JsonException {
        return new JsonParser(text, false, null).document();
    }

    /**
     * Parses leniently and records for every value its start and end offset in {@code text}, so that a caller can
     * take the exact source text of a nested value.
     */
    public static JsonValue lenientWithSpans(String text, IdentityHashMap<JsonValue, int[]> spans)
            throws JsonException {
        return new JsonParser(text, false, spans).document();
    }

    public static String decodeUtf8(byte[] utf8) throws JsonException {
        try {
            return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(utf8)).toString();
        } catch (CharacterCodingException e) {
            throw new JsonException("not valid UTF-8", e);
        }
    }

    private JsonValue document() throws JsonException {
        skipWhitespace();
        JsonValue v = value(1);
        skipWhitespace();
        if (pos != text.length()) {
            throw error("more than one JSON value");
        }
        return v;
    }

    private JsonValue value(int depth) throws JsonException {
        if (pos >= text.length()) {
            throw error("unexpected end");
        }
        int start = pos;
        char c = text.charAt(pos);
        JsonValue v = switch (c) {
            case '{' -> object(depth);
            case '[' -> array(depth);
            case '"' -> new JsonValue.JString(string());
            case 't' -> literal("true", new JsonValue.JBool(true));
            case 'f' -> literal("false", new JsonValue.JBool(false));
            case 'n' -> literal("null", new JsonValue.JNull());
            default -> {
                if (c == '-' || (c >= '0' && c <= '9')) {
                    yield number();
                }
                throw error("unexpected character");
            }
        };
        if (spans != null) {
            spans.put(v, new int[] { start, pos });
        }
        return v;
    }

    private void checkDepth(int depth) throws JsonException {
        if (depth > (strict ? MAX_STRICT_DEPTH : MAX_LENIENT_DEPTH)) {
            throw error("nesting too deep");
        }
    }

    private JsonValue object(int depth) throws JsonException {
        checkDepth(depth);
        pos++;
        Map<String, JsonValue> members = new LinkedHashMap<>();
        skipWhitespace();
        if (peek() == '}') {
            pos++;
            return new JsonValue.JObject(members);
        }
        while (true) {
            skipWhitespace();
            if (peek() != '"') {
                throw error("member name expected");
            }
            String name = string();
            skipWhitespace();
            expect(':');
            skipWhitespace();
            JsonValue v = value(depth + 1);
            if (members.put(name, v) != null) {
                throw error("duplicate member name");
            }
            skipWhitespace();
            char c = next();
            if (c == '}') {
                return new JsonValue.JObject(members);
            }
            if (c != ',') {
                throw error("',' or '}' expected");
            }
        }
    }

    private JsonValue array(int depth) throws JsonException {
        checkDepth(depth);
        pos++;
        List<JsonValue> items = new ArrayList<>();
        skipWhitespace();
        if (peek() == ']') {
            pos++;
            return new JsonValue.JArray(items);
        }
        while (true) {
            skipWhitespace();
            items.add(value(depth + 1));
            skipWhitespace();
            char c = next();
            if (c == ']') {
                return new JsonValue.JArray(items);
            }
            if (c != ',') {
                throw error("',' or ']' expected");
            }
        }
    }

    private String string() throws JsonException {
        pos++;
        StringBuilder sb = new StringBuilder();
        while (true) {
            if (pos >= text.length()) {
                throw error("unterminated string");
            }
            char c = text.charAt(pos++);
            if (c == '"') {
                break;
            }
            if (c < 0x20) {
                throw error("control character in string");
            }
            if (c != '\\') {
                sb.append(c);
                continue;
            }
            char e = next();
            switch (e) {
                case '"', '\\', '/' -> sb.append(e);
                case 'b' -> sb.append('\b');
                case 'f' -> sb.append('\f');
                case 'n' -> sb.append('\n');
                case 'r' -> sb.append('\r');
                case 't' -> sb.append('\t');
                case 'u' -> sb.append(hex4());
                default -> throw error("invalid escape");
            }
        }
        String s = sb.toString();
        if (strict) {
            checkIJson(s);
        }
        return s;
    }

    private char hex4() throws JsonException {
        if (pos + 4 > text.length()) {
            throw error("short \\u escape");
        }
        int v = 0;
        for (int i = 0; i < 4; i++) {
            int d = Character.digit(text.charAt(pos++), 16);
            if (d < 0) {
                throw error("invalid \\u escape");
            }
            v = v * 16 + d;
        }
        return (char) v;
    }

    /** Lone surrogates and noncharacters are not I-JSON (RFC 7493 section 2.1). */
    private void checkIJson(String s) throws JsonException {
        for (int i = 0; i < s.length();) {
            char c = s.charAt(i);
            if (Character.isHighSurrogate(c)) {
                if (i + 1 >= s.length() || !Character.isLowSurrogate(s.charAt(i + 1))) {
                    throw error("lone surrogate");
                }
            } else if (Character.isLowSurrogate(c)) {
                throw error("lone surrogate");
            }
            int cp = s.codePointAt(i);
            if (!allowNoncharacters && isNoncharacter(cp)) {
                throw error("noncharacter");
            }
            i += Character.charCount(cp);
        }
    }

    public static boolean isNoncharacter(int cp) {
        return (cp >= 0xFDD0 && cp <= 0xFDEF) || (cp & 0xFFFE) == 0xFFFE;
    }

    private JsonValue number() throws JsonException {
        int start = pos;
        if (peek() == '-') {
            pos++;
        }
        if (peek() == '0') {
            pos++;
        } else if (isDigit(peek())) {
            while (isDigit(peek())) {
                pos++;
            }
        } else {
            throw error("digit expected");
        }
        if (peek() == '.') {
            pos++;
            if (!isDigit(peek())) {
                throw error("digit expected after '.'");
            }
            while (isDigit(peek())) {
                pos++;
            }
        }
        if (peek() == 'e' || peek() == 'E') {
            pos++;
            if (peek() == '+' || peek() == '-') {
                pos++;
            }
            if (!isDigit(peek())) {
                throw error("digit expected in exponent");
            }
            while (isDigit(peek())) {
                pos++;
            }
        }
        String t = text.substring(start, pos);
        BigDecimal value;
        try {
            value = new BigDecimal(t);
        } catch (NumberFormatException | ArithmeticException e) {
            // The exponent exceeds BigDecimal. A zero mantissa is still zero (0e99999999999999999999 is 0); any other
            // mantissa makes the number too large or a fraction, so it has no integer value.
            int exponent = Math.max(t.indexOf('e'), t.indexOf('E'));
            value = t.substring(0, exponent).chars().allMatch(ch -> ch == '0' || ch == '-' || ch == '.')
                    ? BigDecimal.ZERO
                    : null;
        }
        return new JsonValue.JNumber(t, value);
    }

    private JsonValue literal(String word, JsonValue v) throws JsonException {
        if (!text.startsWith(word, pos)) {
            throw error("unexpected literal");
        }
        pos += word.length();
        return v;
    }

    private static boolean isDigit(char c) {
        return c >= '0' && c <= '9';
    }

    private char peek() {
        return pos < text.length() ? text.charAt(pos) : '\0';
    }

    private char next() throws JsonException {
        if (pos >= text.length()) {
            throw error("unexpected end");
        }
        return text.charAt(pos++);
    }

    private void expect(char c) throws JsonException {
        if (next() != c) {
            throw error("'" + c + "' expected");
        }
    }

    private void skipWhitespace() {
        while (pos < text.length()) {
            char c = text.charAt(pos);
            if (c != ' ' && c != '\t' && c != '\n' && c != '\r') {
                return;
            }
            pos++;
        }
    }

    private JsonException error(String message) {
        return new JsonException(message + " at offset " + pos);
    }
}
