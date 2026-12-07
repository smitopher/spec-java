// SPDX-License-Identifier: Apache-2.0

package io.github.smitopher.homemandate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.stream.Stream;

import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import io.github.smitopher.homemandate.harness.Harness;
import io.github.smitopher.homemandate.json.JsonParser;
import io.github.smitopher.homemandate.json.JsonValue;
import io.github.smitopher.homemandate.json.JsonValue.JObject;
import io.github.smitopher.homemandate.json.JsonValue.JString;
import io.github.smitopher.homemandate.json.JsonWriter;

/**
 * Runs the cases of the conformance classes {@code evaluator}, {@code selection}, {@code signatures}, {@code audit}
 * and {@code audit-anchored} (SPEC-v0 section 8.1) through the
 * process harness, the same way {@code mandate-conformance -exec} does, from the spec submodule.
 *
 * @author Christopher Smith - Initial contribution
 */
class ConformanceTest {

    private static final Path SPEC = Path.of(System.getProperty("spec.dir", "spec"));

    private final Harness harness = new Harness();

    /** A case file with the exact source text of every value, so that documents reach the harness byte for byte. */
    private record CaseFile(String text, JObject root, IdentityHashMap<JsonValue, int[]> spans) {
        static CaseFile read(String name) throws Exception {
            String text = Files.readString(SPEC.resolve("conformance").resolve(name), StandardCharsets.UTF_8);
            IdentityHashMap<JsonValue, int[]> spans = new IdentityHashMap<>();
            JObject root = (JObject) JsonParser.lenientWithSpans(text, spans);
            return new CaseFile(text, root, spans);
        }

        String raw(JsonValue v) {
            int[] s = spans.get(v);
            return text.substring(s[0], s[1]);
        }

        List<JsonValue> list(String member) {
            return ((JsonValue.JArray) root.get(member)).items();
        }
    }

    @Test
    void normativeDataMatchesManifest() throws Exception {
        JObject manifest = (JObject) JsonParser.lenient(Files.readString(SPEC.resolve("conformance/manifest.json")));
        check(manifest, "vocabulary/v0.json", "vocabulary-v0.json");
        check(manifest, "data/forbidden-codepoints-v0.json", "forbidden-codepoints-v0.json");
        check(manifest, "schema/audit-v0.schema.json", "audit-v0.schema.json");
        check(manifest, "schema/audit-v1.schema.json", "audit-v1.schema.json");
        check(manifest, "data/corrections-v0.json", "corrections-v0.json");
    }

    private static void check(JObject manifest, String path, String resource) throws IOException, Exception {
        String expected = null;
        for (JsonValue f : ((JsonValue.JArray) manifest.get("files")).items()) {
            JObject file = (JObject) f;
            if (path.equals(((JString) file.get("path")).value())) {
                expected = ((JString) file.get("sha256")).value();
            }
        }
        byte[] bytes;
        try (var in = Vocabulary.class.getResourceAsStream(resource)) {
            bytes = in.readAllBytes();
        }
        String actual = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
        assertEquals(expected, actual, resource + " differs from " + path + " of the spec tag");
    }

    @TestFactory
    Stream<DynamicTest> cases() throws Exception {
        CaseFile f = CaseFile.read("cases-v0.json");
        return f.list("cases").stream().map(v -> {
            JObject c = (JObject) v;
            return DynamicTest.dynamicTest(id(c), () -> runCase(f, c));
        });
    }

    private void runCase(CaseFile f, JObject c) throws Exception {
        String line = "{\"op\":\"evaluate\",\"id\":" + f.raw(c.get("id")) + "," + mandateMember(f, c) + ",\"request\":"
                + request(f, c, true) + "}";
        assertResult(c, (JObject) JsonParser.lenient(harness.handle(line)));
    }

    @TestFactory
    Stream<DynamicTest> selections() throws Exception {
        CaseFile f = CaseFile.read("selection-v0.json");
        return f.list("cases").stream().map(v -> {
            JObject c = (JObject) v;
            return DynamicTest.dynamicTest(id(c), () -> {
                StringBuilder mandates = new StringBuilder("[");
                for (JsonValue m : ((JsonValue.JArray) c.get("mandates")).items()) {
                    JObject stored = (JObject) m;
                    if (mandates.length() > 1) {
                        mandates.append(',');
                    }
                    mandates.append("{\"mandate\":")
                            .append(JsonWriter.compact(new JString(f.raw(stored.get("mandate_inline")))));
                    if (stored.has("revoked")) {
                        mandates.append(",\"revoked\":").append(f.raw(stored.get("revoked")));
                    }
                    mandates.append('}');
                }
                mandates.append(']');
                // mandate-conformance leaves the member out when no mandates are stored.
                String stored = mandates.length() == 2 ? "" : ",\"mandates\":" + mandates;
                String line = "{\"op\":\"select\",\"id\":" + f.raw(c.get("id")) + stored + ",\"subject\":"
                        + f.raw(c.get("subject")) + ",\"request\":" + request(f, c, false) + "}";
                JObject response = assertResult(c, (JObject) JsonParser.lenient(harness.handle(line)));
                assertEquals(c.get("selected") instanceof JString s ? s.value() : null, text(response, "selected"),
                        id(c) + ": " + JsonWriter.compact(response));
            });
        });
    }

    /** The request of a case, with its members copied as source text. */
    private static String request(CaseFile f, JObject c, boolean withStatus) {
        List<String> members = withStatus ? List.of("resource", "action", "parameters", "time", "timezone", "revoked")
                : List.of("resource", "action", "parameters", "time", "timezone");
        StringBuilder request = new StringBuilder("{");
        for (String member : members) {
            if (c.has(member)) {
                if (request.length() > 1) {
                    request.append(',');
                }
                request.append('"').append(member).append("\":").append(f.raw(c.get(member)));
            }
        }
        return request.append('}').toString();
    }

    /** Compares the members section 8 defines for cases-v0.json and selection-v0.json. */
    private static JObject assertResult(JObject c, JObject response) {
        String why = id(c) + ": " + JsonWriter.compact(response) + " — " + text(c, "why");
        assertNull(response.get("error"), why);
        assertEquals(text(c, "expected"), text(response, "decision"), why);
        assertEquals(text(c, "reason"), text(response, "reason"), why);
        if (c.has("rule_id")) {
            assertEquals(c.get("rule_id") instanceof JString s ? s.value() : null, text(response, "rule_id"), why);
        }
        if (c.has("approval_timeout")) {
            assertEquals(text(c, "approval_timeout"), text(response, "approval_timeout"), why);
        }
        boolean notEnforced = c.get("enforced") instanceof JsonValue.JBool b && !b.value();
        assertEquals(notEnforced, response.has("enforced"), why);
        boolean confirm = c.get("confirm") instanceof JsonValue.JBool b && b.value();
        assertEquals(confirm, response.has("confirm"), why);
        if (c.has("limited_rules")) {
            assertEquals(JsonWriter.compact(c.get("limited_rules")),
                    response.has("limited_rules") ? JsonWriter.compact(response.get("limited_rules")) : "[]", why);
        } else {
            assertFalse(response.has("limited_rules"), why);
        }
        return response;
    }

    @TestFactory
    Stream<DynamicTest> signedMandates() throws Exception {
        CaseFile f = CaseFile.read("signed-v0.json");
        return f.list("cases").stream().map(v -> {
            JObject c = (JObject) v;
            return DynamicTest.dynamicTest(id(c), () -> {
                String keys = Files.readString(SPEC.resolve(text(c, "keys")), StandardCharsets.UTF_8);
                // mandate-conformance omits an empty issuer (omitempty); g09 has one.
                String issuer = text(c, "issuer").isEmpty() ? "" : ",\"issuer\":" + f.raw(c.get("issuer"));
                String line = "{\"op\":\"verify_signed\",\"id\":" + f.raw(c.get("id")) + ",\"jws\":"
                        + f.raw(c.get("jws")) + issuer + ",\"keys\":" + JsonWriter.compact(new JString(keys)) + "}";
                JObject response = (JObject) JsonParser.lenient(harness.handle(line));
                String why = id(c) + ": " + JsonWriter.compact(response) + " — " + text(c, "why");
                if (c.has("requires")) {
                    // ES256 is optional and not supported: such a case is not applicable (SPEC-v0 section 10.2).
                    assertEquals("{\"error\":\"unsupported\"}", JsonWriter.compact(response), why);
                    return;
                }
                if ("valid".equals(text(c, "expected"))) {
                    assertEquals("{\"valid\":true,\"digest\":\"" + text(c, "digest") + "\"}",
                            JsonWriter.compact(response), why);
                } else {
                    assertEquals("{\"valid\":false}", JsonWriter.compact(response), why);
                }
            });
        });
    }

    @TestFactory
    Stream<DynamicTest> successions() throws Exception {
        CaseFile f = CaseFile.read("succession-v0.json");
        return f.list("cases").stream().map(v -> {
            JObject c = (JObject) v;
            return DynamicTest.dynamicTest(id(c), () -> {
                boolean revoked = c.get("stored_revoked") instanceof JsonValue.JBool b && b.value();
                String line = "{\"op\":\"succession\",\"id\":" + f.raw(c.get("id")) + ",\"stored\":"
                        + JsonWriter.compact(new JString(f.raw(c.get("stored")))) + ",\"offered\":"
                        + JsonWriter.compact(new JString(f.raw(c.get("offered"))))
                        + (revoked ? ",\"stored_revoked\":true" : "") + "}";
                JObject response = (JObject) JsonParser.lenient(harness.handle(line));
                boolean confirm = c.get("confirm") instanceof JsonValue.JBool b && b.value();
                String expected = "accept".equals(text(c, "expected"))
                        ? (confirm ? "{\"accept\":true,\"confirm\":true}" : "{\"accept\":true}")
                        : "{\"accept\":false}";
                assertEquals(expected, JsonWriter.compact(response),
                        id(c) + ": " + JsonWriter.compact(response) + " — " + text(c, "why"));
            });
        });
    }

    @TestFactory
    Stream<DynamicTest> invalidMandates() throws Exception {
        CaseFile f = CaseFile.read("invalid-v0.json");
        return f.list("cases").stream().map(v -> {
            JObject c = (JObject) v;
            return DynamicTest.dynamicTest(id(c), () -> {
                JObject response = validate(f, c);
                assertEquals("{\"valid\":false}", JsonWriter.compact(response), id(c) + ": " + text(c, "why"));
            });
        });
    }

    @TestFactory
    Stream<DynamicTest> digests() throws Exception {
        CaseFile f = CaseFile.read("digest-v0.json");
        return f.list("cases").stream().map(v -> {
            JObject c = (JObject) v;
            return DynamicTest.dynamicTest(id(c), () -> {
                JObject response = validate(f, c);
                String why = id(c) + ": " + JsonWriter.compact(response) + " — " + text(c, "why");
                assertTrue(response.get("valid") instanceof JsonValue.JBool b && b.value(), why);
                assertEquals(text(c, "digest"), text(response, "digest"), why);
            });
        });
    }

    @TestFactory
    Stream<DynamicTest> auditLogs() throws Exception {
        return Stream.of("audit-v0.json", "audit-v1.json").flatMap(name -> {
            CaseFile f;
            try {
                f = CaseFile.read(name);
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
            return f.list("logs").stream().map(v -> {
                JObject c = (JObject) v;
                return DynamicTest.dynamicTest(id(c), () -> auditLog(f, c));
            });
        });
    }

    private void auditLog(CaseFile f, JObject c) throws Exception {
        StringBuilder line = new StringBuilder("{\"op\":\"verify_audit\",\"id\":").append(f.raw(c.get("id")));
        List<JsonValue> entries = c.get("entries") instanceof JsonValue.JArray a ? a.items() : List.of();
        // mandate-conformance omits empty arrays and strings (omitempty).
        if (!entries.isEmpty()) {
            line.append(",\"entries\":[");
            for (int i = 0; i < entries.size(); i++) {
                line.append(i > 0 ? "," : "").append(JsonWriter.compact(new JString(f.raw(entries.get(i)))));
            }
            line.append(']');
        }
        for (String member : List.of("jsonl", "jsonl_base64", "entries_base64", "log_id", "last_seen")) {
            if (c.has(member) && !"".equals(text(c, member))) {
                line.append(",\"").append(member).append("\":").append(f.raw(c.get(member)));
            }
        }
        if (c.has("keys")) {
            String keys = Files.readString(SPEC.resolve(text(c, "keys")), StandardCharsets.UTF_8);
            line.append(",\"keys\":").append(JsonWriter.compact(new JString(keys)));
        }
        line.append('}');
        JObject response = (JObject) JsonParser.lenient(harness.handle(line.toString()));
        String why = id(c) + ": " + JsonWriter.compact(response) + " — " + text(c, "why");
        if (c.has("requires")) {
            // ES256 is optional and not supported: such a case is not applicable (SPEC-v0 section 10.2).
            assertEquals("{\"error\":\"unsupported\"}", JsonWriter.compact(response), why);
            return;
        }
        boolean valid = "valid".equals(text(c, "expected"));
        java.util.Map<String, JsonValue> expected = new java.util.LinkedHashMap<>();
        expected.put("valid", new JsonValue.JBool(valid));
        if (response.has("entries") && !(c.has("jsonl") || c.has("jsonl_base64"))) {
            int count = c.has("entries_base64") ? ((JsonValue.JArray) c.get("entries_base64")).items().size()
                    : entries.size();
            assertEquals(count, ((JsonValue.JNumber) response.get("entries")).safeInteger().intValue(), why);
        }
        expected.put("entries", response.get("entries"));
        for (String member : List.of("broken_at", "anchored", "integrity_broken_at", "conformance_broken_at",
                "unknown_version_at", "checkpoint_gap_at")) {
            if (c.has(member)) {
                expected.put(member, c.get(member));
            }
        }
        assertEquals(JsonWriter.canonical(new JObject(expected)), JsonWriter.canonical(response), why);

        if (c.get("entry_digests") instanceof JsonValue.JArray digests) {
            for (int i = 0; i < digests.items().size(); i++) {
                String request = "{\"op\":\"entry_digest\",\"entry\":"
                        + JsonWriter.compact(new JString(f.raw(entries.get(i)))) + "}";
                JObject r = (JObject) JsonParser.lenient(harness.handle(request));
                assertEquals(((JString) digests.items().get(i)).value(), text(r, "digest"), id(c) + " entry " + i);
            }
        }
    }

    private JObject validate(CaseFile f, JObject c) throws Exception {
        String line = "{\"op\":\"validate\",\"id\":" + f.raw(c.get("id")) + "," + mandateMember(f, c) + "}";
        return (JObject) JsonParser.lenient(harness.handle(line));
    }

    /** The mandate of a case as the harness receives it: JSON text inside a string, or base64. */
    private static String mandateMember(CaseFile f, JObject c) throws IOException {
        if (c.has("mandate_base64")) {
            return "\"mandate_base64\":" + f.raw(c.get("mandate_base64"));
        }
        String text;
        if (c.has("mandate")) {
            text = Files.readString(SPEC.resolve(((JString) c.get("mandate")).value()), StandardCharsets.UTF_8);
        } else if (c.has("mandate_raw")) {
            text = ((JString) c.get("mandate_raw")).value();
        } else {
            text = f.raw(c.get("mandate_inline"));
        }
        return "\"mandate\":" + JsonWriter.compact(new JString(text));
    }

    private static String id(JObject c) {
        return text(c, "id");
    }

    private static String text(JObject o, String member) {
        return o.get(member) instanceof JString s ? s.value() : null;
    }
}
