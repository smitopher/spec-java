/*
 * Copyright 2026 Christopher Smith
 * SPDX-License-Identifier: Apache-2.0
 */
package io.github.smitopher.homemandate.harness;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.smitopher.homemandate.Evaluator;
import io.github.smitopher.homemandate.Mandate;
import io.github.smitopher.homemandate.MandateParser;
import io.github.smitopher.homemandate.MandateParser.InvalidMandateException;
import io.github.smitopher.homemandate.Request;
import io.github.smitopher.homemandate.Result;
import io.github.smitopher.homemandate.json.JsonException;
import io.github.smitopher.homemandate.json.JsonParser;
import io.github.smitopher.homemandate.json.JsonValue;
import io.github.smitopher.homemandate.json.JsonValue.JArray;
import io.github.smitopher.homemandate.json.JsonValue.JBool;
import io.github.smitopher.homemandate.json.JsonValue.JObject;
import io.github.smitopher.homemandate.json.JsonValue.JString;
import io.github.smitopher.homemandate.json.JsonWriter;

/**
 * The process binding of the test interface (SPEC-v0 section 10.2): one JSON request per line on standard input, one
 * JSON response per line on standard output. It holds no state and touches no real mandates, so it is safe to ship
 * (section 10.1); it is still meant for conformance testing only.
 *
 * @author Christopher Smith - Initial contribution
 */
public final class Harness {

    static final String NAME = "home-mandate-java";
    private static final List<String> OPS = List.of("validate", "evaluate");

    private final MandateParser parser = new MandateParser();
    private final Evaluator evaluator = new Evaluator();

    public static void main(String[] args) throws IOException {
        Harness harness = new Harness();
        PrintStream out = new PrintStream(System.out, false, StandardCharsets.UTF_8);
        try (BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = in.readLine()) != null) {
                out.print(harness.handle(line));
                out.print('\n');
                out.flush();
            }
        }
    }

    /** Answers one request line. Never throws: anything unexpected becomes an {@code error} response. */
    public String handle(String line) {
        try {
            return JsonWriter.compact(respond(line));
        } catch (Malformed e) {
            return JsonWriter.compact(error(e.getMessage()));
        } catch (RuntimeException e) {
            return JsonWriter.compact(error("internal: " + e));
        }
    }

    private JObject respond(String line) throws Malformed {
        JsonValue parsed;
        try {
            parsed = JsonParser.lenient(line);
        } catch (JsonException e) {
            throw new Malformed("request is not JSON: " + e.getMessage());
        }
        if (!(parsed instanceof JObject req) || !(req.get("op") instanceof JString op)) {
            throw new Malformed("request is an object with an op");
        }
        return switch (op.value()) {
            case "capabilities" -> {
                members(req, Set.of());
                Map<String, JsonValue> m = new LinkedHashMap<>();
                m.put("name", new JString(NAME));
                m.put("version", new JString(version()));
                m.put("ops", new JArray(OPS.stream().<JsonValue> map(JString::new).toList()));
                yield new JObject(m);
            }
            case "validate" -> {
                members(req, Set.of("mandate", "mandate_base64"));
                Map<String, JsonValue> m = new LinkedHashMap<>();
                try {
                    Mandate mandate = parser.parse(mandateBytes(req));
                    m.put("valid", new JBool(true));
                    m.put("digest", new JString(mandate.digest()));
                } catch (InvalidMandateException e) {
                    m.put("valid", new JBool(false));
                }
                yield new JObject(m);
            }
            case "evaluate" -> {
                members(req, Set.of("mandate", "mandate_base64", "request"));
                if (!(req.get("request") instanceof JObject r)) {
                    throw new Malformed("evaluate needs a request object");
                }
                byte[] bytes = mandateBytes(req);
                RequestReader reader = new RequestReader(r);
                Result result;
                try {
                    Mandate mandate = parser.parse(bytes);
                    result = reader.valid ? evaluator.evaluate(mandate, reader.request)
                            : new Result(Mandate.Decision.DENY, Result.Reason.INVALID_REQUEST, null, null,
                                    mandate.digest(), true, false, List.of());
                } catch (InvalidMandateException e) {
                    result = Evaluator.invalidMandate();
                }
                yield result(result);
            }
            default -> unsupported();
        };
    }

    static JObject result(Result r) {
        Map<String, JsonValue> m = new LinkedHashMap<>();
        m.put("decision", new JString(r.decision().code()));
        m.put("reason", new JString(r.reason().code()));
        if (r.ruleId() != null) {
            m.put("rule_id", new JString(r.ruleId()));
        }
        if (r.approval() != null) {
            m.put("approval_timeout", new JString(r.approval().timeout()));
            m.put("approvers", new JArray(r.approval().approvers().stream().<JsonValue> map(JString::new).toList()));
        }
        if (r.mandateDigest() != null) {
            m.put("mandate_digest", new JString(r.mandateDigest()));
        }
        if (!r.enforced()) {
            m.put("enforced", new JBool(false));
        }
        if (r.confirm()) {
            m.put("confirm", new JBool(true));
        }
        if (!r.limitedRules().isEmpty()) {
            m.put("limited_rules", new JArray(r.limitedRules().stream().<JsonValue> map(JString::new).toList()));
        }
        return new JObject(m);
    }

    /**
     * Reads the {@code request} member of {@code evaluate}. A member this binding does not define is malformed and
     * answered with an error; a member of the wrong type is an invalid request, which the evaluation denies.
     */
    private static final class RequestReader {
        final Request request;
        final boolean valid;

        RequestReader(JObject r) throws Malformed {
            members(r, Set.of("resource", "action", "parameters", "time", "timezone", "revoked"), false);
            boolean ok = true;
            String entityId = null;
            String category = null;
            List<String> areas = new ArrayList<>();
            boolean critical = false;
            if (r.get("resource") instanceof JObject res) {
                members(res, Set.of("entity_id", "category", "areas", "critical"), false);
                if (res.get("entity_id") instanceof JString s) {
                    entityId = s.value();
                }
                if (res.has("category")) {
                    if (res.get("category") instanceof JString s) {
                        category = s.value();
                    } else {
                        ok = false;
                    }
                }
                if (res.has("areas")) {
                    if (res.get("areas") instanceof JArray a) {
                        for (JsonValue v : a.items()) {
                            if (v instanceof JString s) {
                                areas.add(s.value());
                            } else {
                                ok = false;
                            }
                        }
                    } else {
                        ok = false;
                    }
                }
                if (res.has("critical")) {
                    if (res.get("critical") instanceof JBool b) {
                        critical = b.value();
                    } else {
                        ok = false;
                    }
                }
            } else {
                ok = false;
            }
            String action = r.get("action") instanceof JString s ? s.value() : null;
            Map<String, JsonValue> parameters = Map.of();
            if (r.has("parameters")) {
                if (r.get("parameters") instanceof JObject p) {
                    parameters = p.members();
                } else {
                    ok = false;
                }
            }
            String time = r.get("time") instanceof JString s ? s.value() : null;
            String timezone = null;
            if (r.has("timezone")) {
                if (r.get("timezone") instanceof JString s) {
                    timezone = s.value();
                } else {
                    ok = false;
                }
            }
            boolean revoked = false;
            if (r.has("revoked")) {
                if (r.get("revoked") instanceof JBool b) {
                    revoked = b.value();
                } else {
                    ok = false;
                }
            }
            this.request = new Request(entityId, category, List.copyOf(areas), critical, action, parameters, time,
                    timezone, revoked);
            this.valid = ok;
        }
    }

    private static byte[] mandateBytes(JObject req) throws Malformed {
        boolean text = req.has("mandate");
        boolean base64 = req.has("mandate_base64");
        if (text == base64) {
            throw new Malformed("exactly one of mandate and mandate_base64");
        }
        if (text) {
            if (!(req.get("mandate") instanceof JString s)) {
                throw new Malformed("mandate is JSON text in a string");
            }
            // A string with a lone surrogate has no UTF-8 form. getBytes would replace it with '?', which could turn
            // an invalid document into a valid one, so the document is passed on as bytes that are not UTF-8.
            try {
                java.nio.ByteBuffer buf = StandardCharsets.UTF_8.newEncoder()
                        .encode(java.nio.CharBuffer.wrap(s.value()));
                return java.util.Arrays.copyOf(buf.array(), buf.limit());
            } catch (java.nio.charset.CharacterCodingException e) {
                return new byte[] { (byte) 0xFF };
            }
        }
        if (!(req.get("mandate_base64") instanceof JString s)) {
            throw new Malformed("mandate_base64 is a string");
        }
        return base64(s.value());
    }

    private static byte[] base64(String s) throws Malformed {
        byte[] bytes;
        try {
            bytes = Base64.getDecoder().decode(s);
        } catch (IllegalArgumentException e) {
            throw new Malformed("not base64");
        }
        // Canonical base64 only (RFC 4648 sections 3.3 and 3.5): re-encoding must give the same text.
        if (!Base64.getEncoder().encodeToString(bytes).equals(s)) {
            throw new Malformed("not canonical base64");
        }
        return bytes;
    }

    private static void members(JObject o, Set<String> allowed) throws Malformed {
        members(o, allowed, true);
    }

    private static void members(JObject o, Set<String> allowed, boolean topLevel) throws Malformed {
        for (String name : o.members().keySet()) {
            if (topLevel && ("op".equals(name) || "id".equals(name))) {
                continue;
            }
            if (!allowed.contains(name)) {
                throw new Malformed("unknown member " + name);
            }
        }
    }

    private static JObject error(String message) {
        return new JObject(Map.of("error", new JString(message)));
    }

    private static JObject unsupported() {
        return error("unsupported");
    }

    private static String version() {
        String v = Harness.class.getPackage().getImplementationVersion();
        return v != null ? v : "dev";
    }

    private static final class Malformed extends Exception {
        private static final long serialVersionUID = 1L;

        Malformed(String message) {
            super(message);
        }
    }
}
