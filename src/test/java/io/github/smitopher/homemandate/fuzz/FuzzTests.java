// SPDX-License-Identifier: Apache-2.0

package io.github.smitopher.homemandate.fuzz;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import com.code_intelligence.jazzer.junit.FuzzTest;
import com.code_intelligence.jazzer.mutation.annotation.NotNull;

import io.github.smitopher.homemandate.AuditVerifier;
import io.github.smitopher.homemandate.Mandate;
import io.github.smitopher.homemandate.MandateParser;
import io.github.smitopher.homemandate.MandateParser.InvalidMandateException;
import io.github.smitopher.homemandate.harness.AuthZenPdp;
import io.github.smitopher.homemandate.harness.Harness;
import io.github.smitopher.homemandate.json.JsonException;
import io.github.smitopher.homemandate.json.JsonParser;
import io.github.smitopher.homemandate.json.JsonValue;
import io.github.smitopher.homemandate.json.JsonValue.JArray;
import io.github.smitopher.homemandate.json.JsonValue.JObject;
import io.github.smitopher.homemandate.json.JsonValue.JString;
import io.github.smitopher.homemandate.json.JsonWriter;
import io.github.smitopher.homemandate.signature.CheckpointKeys;
import io.github.smitopher.homemandate.signature.SignedMandateVerifier;

/**
 * Fuzz tests for every input this library reads from outside: JSON documents, mandates, harness requests, signed
 * mandates with their key sets, audit logs with their key sets, and the requests of the test PDP. The seeds are the
 * conformance cases of the specification.
 * <p>
 * A normal test run runs each target once for every seed and every input saved in {@code FuzzTestsInputs} (regression
 * mode). With {@code JAZZER_FUZZ=1}, Jazzer fuzzes the one target that {@code --tests} selects; the scheduled workflow
 * does that for each target on the 1st and 15th of every month.
 *
 * @author Christopher Smith - Initial contribution
 */
class FuzzTests {

    private static final Path SPEC = Path.of(System.getProperty("spec.dir", "spec"));
    /** The codes of the test PDP: an answer, a state set, or a request of another form. */
    private static final Set<Integer> PDP_STATUSES = Set.of(200, 204, 400);

    private final MandateParser parser = new MandateParser();
    private final Harness harness = new Harness();

    /**
     * The strict parser fails only with its own exception, and the canonical form of what it reads, where there is one,
     * reads back to itself.
     */
    @MethodSource("documents")
    @FuzzTest
    void json(byte @NotNull [] document) {
        JsonValue value;
        try {
            value = JsonParser.strict(document);
        } catch (JsonException e) {
            return;
        }
        String canonical;
        try {
            canonical = JsonWriter.canonical(value);
        } catch (IllegalArgumentException e) {
            // Documented: the canonical form exists only for integers of magnitude at most 2^53 - 1 (section 3.2).
            return;
        }
        try {
            assertEquals(canonical, JsonWriter.canonical(JsonParser.strict(canonical)));
        } catch (JsonException e) {
            throw new AssertionError("the canonical form does not read back: " + canonical, e);
        }
    }

    /** A mandate is valid or rejected, and a valid one has the same digest after a round trip. */
    @MethodSource("documents")
    @FuzzTest
    void mandate(byte @NotNull [] document) throws InvalidMandateException {
        Mandate mandate;
        try {
            mandate = parser.parse(document);
        } catch (InvalidMandateException e) {
            return;
        }
        byte[] canonical = JsonWriter.canonical(mandate.document()).getBytes(StandardCharsets.UTF_8);
        assertEquals(mandate.digest(), parser.parse(canonical).digest());
    }

    /** Every request line gets a response, and none of them reports an internal error. */
    @MethodSource("harnessLines")
    @FuzzTest
    void harness(@NotNull String line) {
        String response = harness.handle(line);
        assertFalse(response.startsWith("{\"error\":\"internal"), response);
    }

    @MethodSource("signedMandates")
    @FuzzTest
    void signedMandate(@NotNull String jws, @NotNull String issuer, byte @NotNull [] keys) {
        new SignedMandateVerifier("hm-verifier:conf-0001").verify(jws, issuer, keys);
    }

    /** A log is verified with and without keys, and the report counts the entries it was given. */
    @MethodSource("auditLogs")
    @FuzzTest
    void auditLog(byte @NotNull [] jsonl, byte @NotNull [] keys) {
        List<byte[]> entries = AuditVerifier.splitLines(jsonl);
        assertEquals(entries.size(), new AuditVerifier().verify(entries).entries());
        CheckpointKeys checkpointKeys = CheckpointKeys.parse(keys);
        if (checkpointKeys != null) {
            new AuditVerifier(checkpointKeys, null, null, io.github.smitopher.homemandate.Vocabulary.V0)
                    .verify(entries);
        }
    }

    @MethodSource("pdpExchanges")
    @FuzzTest
    void pdp(byte @NotNull [] state, byte @NotNull [] request) {
        AuthZenPdp pdp = new AuthZenPdp();
        assertTrue(PDP_STATUSES.contains(pdp.control(state).status()));
        AuthZenPdp.Answer answer = pdp.evaluate(request);
        assertTrue(PDP_STATUSES.contains(answer.status()));
    }

    static Stream<Arguments> documents() {
        return mandateTexts().map(t -> Arguments.of((Object) t.getBytes(StandardCharsets.UTF_8)));
    }

    static Stream<Arguments> harnessLines() {
        List<String> lines = new ArrayList<>();
        lines.add("{\"op\":\"capabilities\"}");
        mandateTexts().limit(20).forEach(text -> {
            String mandate = JsonWriter.compact(new JString(text));
            lines.add("{\"op\":\"validate\",\"mandate\":" + mandate + "}");
            lines.add("{\"op\":\"evaluate\",\"mandate\":" + mandate
                    + ",\"request\":{\"resource\":{\"entity_id\":\"light.kitchen\",\"category\":\"light\","
                    + "\"areas\":[\"kitchen\"]},\"action\":\"turn_on\",\"time\":\"2026-10-12T19:00:00+02:00\","
                    + "\"timezone\":\"Europe/Berlin\"}}");
        });
        return lines.stream().map(Arguments::of);
    }

    static Stream<Arguments> signedMandates() {
        return cases("signed-v0.json", "cases").map(c -> Arguments.of(text(c, "jws"), text(c, "issuer"),
                read(SPEC.resolve(text(c, "keys"))).getBytes(StandardCharsets.UTF_8)));
    }

    static Stream<Arguments> auditLogs() {
        return Stream.concat(cases("audit-v0.json", "logs"), cases("audit-v1.json", "logs")).map(c -> {
            byte[] jsonl;
            if (c.get("entries") instanceof JArray entries) {
                StringBuilder s = new StringBuilder();
                entries.items().forEach(
                        e -> s.append(e instanceof JString t ? t.value() : JsonWriter.compact(e)).append('\n'));
                jsonl = s.toString().getBytes(StandardCharsets.UTF_8);
            } else if (c.get("jsonl") instanceof JString s) {
                jsonl = s.value().getBytes(StandardCharsets.UTF_8);
            } else if (c.get("jsonl_base64") instanceof JString s) {
                jsonl = Base64.getDecoder().decode(s.value());
            } else {
                jsonl = new byte[0];
            }
            byte[] keys = c.get("keys") instanceof JString k
                    ? read(SPEC.resolve(k.value())).getBytes(StandardCharsets.UTF_8)
                    : new byte[0];
            return Arguments.of(jsonl, keys);
        });
    }

    static Stream<Arguments> pdpExchanges() {
        return mandateTexts().limit(20).map(text -> {
            String state = "{\"mandates\":[{\"mandate\":" + JsonWriter.compact(new JString(text))
                    + "}],\"directory\":[{\"entity_id\":\"light.kitchen\",\"category\":\"light\",\"areas\":"
                    + "[\"kitchen\"]}],\"time\":\"2026-10-12T19:00:00+02:00\",\"timezone\":\"Europe/Berlin\"}";
            String request = "{\"subject\":{\"type\":\"agent\",\"id\":\"https://example-agent.local/client.json\","
                    + "\"properties\":{\"principal\":\"household:hm-7f3a\"}},\"action\":{\"name\":\"turn_on\"},"
                    + "\"resource\":{\"type\":\"light\",\"id\":\"light.kitchen\"}}";
            return Arguments.of(state.getBytes(StandardCharsets.UTF_8), request.getBytes(StandardCharsets.UTF_8));
        });
    }

    /** The example mandates and the inline mandates of the evaluation cases. */
    private static Stream<String> mandateTexts() {
        List<String> texts = new ArrayList<>();
        try (Stream<Path> files = Files.list(SPEC.resolve("examples"))) {
            files.filter(p -> p.toString().endsWith(".json")).sorted().forEach(p -> texts.add(read(p)));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        cases("cases-v0.json", "cases").filter(c -> c.get("mandate_inline") != null)
                .forEach(c -> texts.add(JsonWriter.compact(c.get("mandate_inline"))));
        return texts.stream();
    }

    private static Stream<JObject> cases(String file, String member) {
        try {
            JObject root = (JObject) JsonParser.lenient(read(SPEC.resolve("conformance").resolve(file)));
            return ((JArray) root.get(member)).items().stream().map(JObject.class::cast);
        } catch (JsonException e) {
            throw new IllegalStateException(file, e);
        }
    }

    private static String read(Path p) {
        try {
            return Files.readString(p, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static String text(JObject o, String member) {
        return o.get(member) instanceof JString s ? s.value() : "";
    }
}
