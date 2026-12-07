// SPDX-License-Identifier: Apache-2.0

package io.github.smitopher.homemandate;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import io.github.smitopher.homemandate.harness.PdpServer;
import io.github.smitopher.homemandate.json.JsonParser;
import io.github.smitopher.homemandate.json.JsonValue;
import io.github.smitopher.homemandate.json.JsonValue.JArray;
import io.github.smitopher.homemandate.json.JsonValue.JBool;
import io.github.smitopher.homemandate.json.JsonValue.JObject;
import io.github.smitopher.homemandate.json.JsonValue.JString;
import io.github.smitopher.homemandate.json.JsonWriter;

/**
 * Runs the cases of the conformance class {@code pdp} (SPEC-v0 section 8.1) over the HTTP binding of section 10.3,
 * the way {@code mandate-conformance -authzen -control} does: the state through the control resource, then the
 * AuthZEN request.
 *
 * @author Christopher Smith - Initial contribution
 */
class PdpConformanceTest {

    private static final Path SPEC = Path.of(System.getProperty("spec.dir", "spec"));
    private static final String TOKEN = "test-token";

    private static PdpServer server;
    private static final HttpClient CLIENT = HttpClient.newHttpClient();

    @BeforeAll
    static void start() throws IOException {
        server = new PdpServer(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), TOKEN);
        server.start();
    }

    @AfterAll
    static void stop() {
        server.stop();
    }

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

        List<JsonValue> cases() {
            return ((JArray) root.get("cases")).items();
        }
    }

    /** The cases of cases-v0.json whose mandate is not revoked. */
    @TestFactory
    Stream<DynamicTest> cases() throws Exception {
        CaseFile f = CaseFile.read("cases-v0.json");
        return f.cases().stream().map(JObject.class::cast)
                .filter(c -> !(c.get("revoked") instanceof JBool b && b.value()))
                .map(c -> DynamicTest.dynamicTest(text(c, "id"), () -> {
                    String mandate = mandateText(f, c);
                    JObject m = (JObject) JsonParser.lenient(mandate);
                    String subject = "{\"type\":\"agent\",\"id\":"
                            + JsonWriter.compact(((JObject) m.get("agent")).get("client_id"))
                            + ",\"properties\":{\"principal\":" + JsonWriter.compact(m.get("principal")) + "}}";
                    String mandates = "[{\"mandate\":" + JsonWriter.compact(new JString(mandate)) + "}]";
                    run(f, c, mandates, subject, text(m, "id"));
                }));
    }

    /** The cases of selection-v0.json without {@code "pdp": false}. */
    @TestFactory
    Stream<DynamicTest> selections() throws Exception {
        CaseFile f = CaseFile.read("selection-v0.json");
        return f.cases().stream().map(JObject.class::cast).filter(c -> !(c.get("pdp") instanceof JBool b && !b.value()))
                .map(c -> DynamicTest.dynamicTest(text(c, "id"), () -> {
                    StringBuilder mandates = new StringBuilder("[");
                    for (JsonValue v : ((JArray) c.get("mandates")).items()) {
                        JObject stored = (JObject) v;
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
                    JObject s = (JObject) c.get("subject");
                    StringBuilder subject = new StringBuilder("{\"type\":\"agent\"");
                    if (s.has("client_id")) {
                        subject.append(",\"id\":").append(f.raw(s.get("client_id")));
                    }
                    if (s.has("principal")) {
                        subject.append(",\"properties\":{\"principal\":").append(f.raw(s.get("principal"))).append('}');
                    }
                    subject.append('}');
                    run(f, c, mandates.toString(), subject.toString(), text(c, "selected"));
                }));
    }

    @Test
    void refusesCallersWithoutTheToken() throws Exception {
        HttpRequest put = HttpRequest.newBuilder(URI.create(server.baseUrl() + "/test/state"))
                .PUT(HttpRequest.BodyPublishers.ofString("{}")).build();
        assertEquals(401, CLIENT.send(put, HttpResponse.BodyHandlers.discarding()).statusCode());
        HttpRequest post = HttpRequest.newBuilder(URI.create(server.baseUrl() + "/access/v1/evaluation"))
                .header("Authorization", "Bearer wrong").POST(HttpRequest.BodyPublishers.ofString("{}")).build();
        assertEquals(401, CLIENT.send(post, HttpResponse.BodyHandlers.discarding()).statusCode());
    }

    @Test
    void refusesAddressesOtherThanLoopback() {
        org.junit.jupiter.api.Assertions.assertThrows(IllegalArgumentException.class,
                () -> new PdpServer(new InetSocketAddress("0.0.0.0", 0), TOKEN));
    }

    @Test
    void deniesASubjectThatIsNotAnAgentWithoutNamingAMandate() throws Exception {
        assertEquals(204, send("PUT", "/test/state", "{\"time\":\"2026-10-12T12:00:00+02:00\"}").statusCode());
        HttpResponse<String> r = send("POST", "/access/v1/evaluation",
                "{\"subject\":{\"type\":\"user\",\"id\":\"a\",\"properties\":{\"principal\":\"household:conf\"}},"
                        + "\"action\":{\"name\":\"turn_on\"},\"resource\":{\"type\":\"light\",\"id\":\"lamp-1\"}}");
        assertEquals("{\"decision\":false,\"context\":{\"outcome\":\"deny\",\"reason\":\"invalid_request\"}}",
                r.body());
    }

    @Test
    void refusesAStateOfAnotherForm() throws Exception {
        assertEquals(400, send("PUT", "/test/state", "{\"mandates\":\"x\"}").statusCode());
        assertEquals(400, send("PUT", "/test/state", "{\"area\":[]}").statusCode());
        assertEquals(400, send("PUT", "/test/state", "{\"directory\":[{\"category\":\"light\"}]}").statusCode());
    }

    private static void run(CaseFile f, JObject c, String mandates, String subject, String mandateId) throws Exception {
        JObject resource = (JObject) c.get("resource");
        StringBuilder state = new StringBuilder("{\"mandates\":").append(mandates).append(",\"directory\":[");
        if (resource.has("category")) {
            state.append(f.raw(resource)).append(']');
        } else {
            state.append(']');
        }
        state.append(",\"time\":").append(f.raw(c.get("time")));
        if (c.has("timezone")) {
            state.append(",\"timezone\":").append(f.raw(c.get("timezone")));
        }
        state.append('}');
        assertEquals(204, send("PUT", "/test/state", state.toString()).statusCode(), state.toString());

        StringBuilder action = new StringBuilder("{\"name\":").append(f.raw(c.get("action")));
        if (c.has("parameters")) {
            action.append(",\"properties\":").append(f.raw(c.get("parameters")));
        }
        action.append('}');
        String type = resource.has("category") ? f.raw(resource.get("category")) : "\"unknown\"";
        String request = "{\"subject\":" + subject + ",\"action\":" + action + ",\"resource\":{\"type\":" + type
                + ",\"id\":" + f.raw(resource.get("entity_id")) + "}}";
        HttpResponse<String> r = send("POST", "/access/v1/evaluation", request);
        String why = text(c, "id") + ": " + r.body() + " — " + text(c, "why");
        assertEquals(200, r.statusCode(), why);
        JObject response = (JObject) JsonParser.lenient(r.body());
        JObject context = (JObject) response.get("context");
        assertEquals("allow".equals(text(c, "expected")), ((JBool) response.get("decision")).value(), why);
        assertEquals(text(c, "expected"), text(context, "outcome"), why);
        assertEquals(text(c, "reason"), text(context, "reason"), why);
        if (c.has("rule_id")) {
            assertEquals(text(c, "rule_id"), text(context, "rule_id"), why);
        }
        if (c.has("approval_timeout")) {
            assertEquals(text(c, "approval_timeout"), text(context, "approval_timeout"), why);
        }
        assertEquals(c.get("enforced") instanceof JBool b && !b.value(), context.has("enforced"), why);
        assertEquals(c.get("confirm") instanceof JBool b && b.value(), context.has("confirm"), why);
        assertEquals(mandateId, text(context, "mandate_id"), why);
    }

    private static HttpResponse<String> send(String method, String path, String body)
            throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder(URI.create(server.baseUrl() + path))
                .header("Authorization", "Bearer " + TOKEN)
                .method(method, HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8)).build();
        return CLIENT.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    private static String mandateText(CaseFile f, JObject c) throws IOException {
        if (c.has("mandate_base64")) {
            return new String(Base64.getDecoder().decode(text(c, "mandate_base64")), StandardCharsets.UTF_8);
        }
        if (c.has("mandate")) {
            return Files.readString(SPEC.resolve(text(c, "mandate")), StandardCharsets.UTF_8);
        }
        return f.raw(c.get("mandate_inline"));
    }

    private static String text(JObject o, String member) {
        return o.get(member) instanceof JString s ? s.value() : null;
    }
}
