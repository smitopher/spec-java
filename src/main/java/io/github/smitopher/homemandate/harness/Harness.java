// SPDX-License-Identifier: Apache-2.0

package io.github.smitopher.homemandate.harness;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.math.BigDecimal;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import io.github.smitopher.homemandate.AuditVerifier;
import io.github.smitopher.homemandate.Evaluator;
import io.github.smitopher.homemandate.Mandate;
import io.github.smitopher.homemandate.MandateParser;
import io.github.smitopher.homemandate.MandateParser.InvalidMandateException;
import io.github.smitopher.homemandate.Request;
import io.github.smitopher.homemandate.Result;
import io.github.smitopher.homemandate.Selection;
import io.github.smitopher.homemandate.Succession;
import io.github.smitopher.homemandate.Vocabulary;
import io.github.smitopher.homemandate.json.JsonException;
import io.github.smitopher.homemandate.json.JsonParser;
import io.github.smitopher.homemandate.json.JsonValue;
import io.github.smitopher.homemandate.json.JsonValue.JArray;
import io.github.smitopher.homemandate.json.JsonValue.JBool;
import io.github.smitopher.homemandate.json.JsonValue.JNumber;
import io.github.smitopher.homemandate.json.JsonValue.JObject;
import io.github.smitopher.homemandate.json.JsonValue.JString;
import io.github.smitopher.homemandate.json.JsonWriter;
import io.github.smitopher.homemandate.signature.CheckpointKeys;
import io.github.smitopher.homemandate.signature.SignedMandateVerifier;

/**
 * The process binding of the test interface (SPEC-v0 section 10.2): one JSON request per line on standard input, one
 * JSON response per line on standard output. It holds no state and touches no real mandates, so it is safe to ship
 * (section 10.1); it is still meant for conformance testing only.
 *
 * @author Christopher Smith - Initial contribution
 */
public final class Harness {

    static final String NAME = "home-mandate-java";
    /** The verifier under test counts as this audience (SPEC-v0 section 8, signed-v0.json). */
    static final String TEST_AUDIENCE = "hm-verifier:conf-0001";
    private static final List<String> OPS = List.of("validate", "evaluate", "select", "succession", "verify_signed",
            "verify_audit", "entry_digest");

    private final MandateParser parser = new MandateParser();
    private final Evaluator evaluator = new Evaluator();
    private final Selection selection = new Selection();
    private final SignedMandateVerifier verifier = new SignedMandateVerifier(TEST_AUDIENCE);

    public static void main(String[] args) throws IOException {
        if (args.length > 0) {
            // The HTTP binding (section 10.3) runs only on this explicit start option, which is off by default.
            PdpServer.serve(args);
            return;
        }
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
                RequestReader reader = new RequestReader(r, true);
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
            case "select" -> {
                members(req, Set.of("mandates", "subject", "request"));
                if (!(req.get("subject") instanceof JObject subj) || !(req.get("request") instanceof JObject r)) {
                    throw new Malformed("select needs a subject and a request");
                }
                // mandate-conformance leaves the member out when no mandates are stored (omitempty).
                List<JsonValue> items;
                if (req.get("mandates") instanceof JArray list) {
                    items = list.items();
                } else if (req.get("mandates") == null || req.get("mandates") instanceof JsonValue.JNull) {
                    items = List.of();
                } else {
                    throw new Malformed("mandates is an array");
                }
                List<Selection.Stored> stored = new ArrayList<>();
                for (JsonValue item : items) {
                    if (!(item instanceof JObject m)) {
                        throw new Malformed("each stored mandate is an object");
                    }
                    members(m, Set.of("mandate", "revoked"), false);
                    boolean revoked = false;
                    if (m.has("revoked")) {
                        if (!(m.get("revoked") instanceof JBool b)) {
                            throw new Malformed("revoked is a boolean");
                        }
                        revoked = b.value();
                    }
                    stored.add(new Selection.Stored(mandateText(m.get("mandate")), revoked));
                }
                members(subj, Set.of("client_id", "principal"), false);
                Selection.Subject subject = new Selection.Subject(
                        subj.get("client_id") instanceof JString s ? s.value() : null,
                        subj.get("principal") instanceof JString s ? s.value() : null);
                // The status comes from the stored mandates, so a select request carries no revoked of its own.
                RequestReader reader = new RequestReader(r, false);
                Selection.Outcome outcome = selection.select(stored, subject, reader.request, reader.valid);
                Map<String, JsonValue> m = resultMembers(outcome.result());
                if (outcome.selected() != null) {
                    m.put("selected", new JString(outcome.selected()));
                }
                yield new JObject(m);
            }
            case "succession" -> {
                members(req, Set.of("stored", "offered", "stored_revoked"));
                boolean storedRevoked = false;
                if (req.has("stored_revoked")) {
                    if (!(req.get("stored_revoked") instanceof JBool b)) {
                        throw new Malformed("stored_revoked is a boolean");
                    }
                    storedRevoked = b.value();
                }
                Succession.Outcome outcome;
                try {
                    outcome = Succession.check(parser.parse(mandateText(req.get("stored"))), storedRevoked,
                            parser.parse(mandateText(req.get("offered"))));
                } catch (InvalidMandateException e) {
                    outcome = new Succession.Outcome(false, false);
                }
                Map<String, JsonValue> m = new LinkedHashMap<>();
                m.put("accept", new JBool(outcome.accept()));
                if (outcome.accept() && outcome.confirm()) {
                    m.put("confirm", new JBool(true));
                }
                yield new JObject(m);
            }
            case "verify_signed" -> {
                members(req, Set.of("jws", "issuer", "keys"));
                // mandate-conformance omits empty strings (omitempty), so a missing jws or issuer is empty.
                String jws = optionalString(req, "jws");
                String issuer = optionalString(req, "issuer");
                byte[] keys = req.has("keys") ? mandateText(req.get("keys")) : new byte[0];
                yield switch (verifier.verify(jws, issuer, keys)) {
                    case SignedMandateVerifier.Verdict.Valid v -> {
                        Map<String, JsonValue> m = new LinkedHashMap<>();
                        m.put("valid", new JBool(true));
                        m.put("digest", new JString(v.mandate().digest()));
                        yield new JObject(m);
                    }
                    case SignedMandateVerifier.Verdict.Invalid i -> new JObject(Map.of("valid", new JBool(false)));
                    case SignedMandateVerifier.Verdict.Unsupported u -> unsupported();
                };
            }
            case "verify_audit" -> verifyAudit(req);
            case "entry_digest" -> {
                members(req, Set.of("entry"));
                String digest = AuditVerifier.entryDigest(entryText(req.get("entry")));
                yield digest == null ? error("the entry has no digest")
                        : new JObject(Map.of("digest", new JString(digest)));
            }
            default -> unsupported();
        };
    }

    private static JObject verifyAudit(JObject req) throws Malformed {
        members(req, Set.of("entries", "jsonl", "entries_base64", "jsonl_base64", "keys", "log_id", "last_seen"));
        long forms = Stream.of("entries", "jsonl", "entries_base64", "jsonl_base64").filter(req::has).count();
        if (forms > 1) {
            throw new Malformed("one form of the log");
        }
        // mandate-conformance omits empty arrays and strings (omitempty): no form at all is a log without entries.
        List<byte[]> entries = new ArrayList<>();
        if (req.has("entries")) {
            JsonValue v = req.get("entries");
            for (JsonValue e : array(v, "entries")) {
                entries.add(entryText(e));
            }
        } else if (req.has("entries_base64")) {
            JsonValue v = req.get("entries_base64");
            for (JsonValue e : array(v, "entries_base64")) {
                if (!(e instanceof JString s)) {
                    throw new Malformed("entries_base64 holds strings");
                }
                entries.add(base64(s.value()));
            }
        } else if (req.has("jsonl")) {
            JsonValue v = req.get("jsonl");
            entries = AuditVerifier.splitLines(entryText(v));
        } else if (req.get("jsonl_base64") instanceof JString s) {
            entries = AuditVerifier.splitLines(base64(s.value()));
        } else if (req.has("jsonl_base64")) {
            throw new Malformed("jsonl_base64 is a string");
        }

        CheckpointKeys keys = null;
        String logId = null;
        AuditVerifier.LastSeen lastSeen = null;
        if (req.has("keys")) {
            keys = CheckpointKeys.parse(mandateText(req.get("keys")));
            if (keys == null) {
                return error("the key set cannot be used");
            }
            if (req.has("log_id")) {
                logId = optionalString(req, "log_id");
            }
            if (req.get("last_seen") instanceof JObject ls) {
                members(ls, Set.of("seq", "digest"), false);
                Long seq = ls.get("seq") instanceof JNumber n ? n.safeInteger() : null;
                if (seq == null || !(ls.get("digest") instanceof JString d)) {
                    throw new Malformed("last_seen has an integer seq and a digest");
                }
                try {
                    lastSeen = new AuditVerifier.LastSeen(seq, d.value());
                } catch (IllegalArgumentException e) {
                    return error(e.getMessage());
                }
            } else if (req.has("last_seen")) {
                throw new Malformed("last_seen is an object");
            }
        } else if (req.has("log_id") || req.has("last_seen")) {
            throw new Malformed("log_id and last_seen only with keys");
        }

        return switch (new AuditVerifier(keys, logId, lastSeen, Vocabulary.V0).verify(entries)) {
            case AuditVerifier.Unsupported u -> unsupported();
            case AuditVerifier.Report r -> {
                Map<String, JsonValue> m = new LinkedHashMap<>();
                m.put("valid", new JBool(r.valid()));
                m.put("entries", number(r.entries()));
                putNumber(m, "broken_at", r.brokenAt());
                putNumber(m, "anchored", r.anchored());
                putNumber(m, "integrity_broken_at", r.integrityBrokenAt());
                putNumber(m, "conformance_broken_at", r.conformanceBrokenAt());
                putNumber(m, "unknown_version_at", r.unknownVersionAt());
                putNumber(m, "checkpoint_gap_at", r.checkpointGapAt());
                yield new JObject(m);
            }
        };
    }

    private static List<JsonValue> array(JsonValue v, String name) throws Malformed {
        if (!(v instanceof JArray a)) {
            throw new Malformed(name + " is an array");
        }
        return a.items();
    }

    private static void putNumber(Map<String, JsonValue> m, String name, Long value) {
        if (value != null) {
            m.put(name, number(value));
        }
    }

    private static JNumber number(long value) {
        return new JNumber(Long.toString(value), BigDecimal.valueOf(value));
    }

    /**
     * An entry or a log as text. A lone surrogate has no UTF-8 form, so it is passed on in the generalized form of
     * UTF-8 (three bytes), which is not UTF-8: the entry is then not I-JSON, but its other members stay readable.
     */
    private static byte[] entryText(JsonValue v) throws Malformed {
        if (!(v instanceof JString s)) {
            throw new Malformed("entries and logs are JSON text in a string");
        }
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        String t = s.value();
        for (int i = 0; i < t.length(); i++) {
            int cp = t.codePointAt(i);
            if (Character.isSupplementaryCodePoint(cp)) {
                i++;
            }
            if (cp < 0x80) {
                out.write(cp);
            } else if (cp < 0x800) {
                out.write(0xC0 | cp >> 6);
                out.write(0x80 | cp & 0x3F);
            } else if (cp < 0x10000) {
                out.write(0xE0 | cp >> 12);
                out.write(0x80 | cp >> 6 & 0x3F);
                out.write(0x80 | cp & 0x3F);
            } else {
                out.write(0xF0 | cp >> 18);
                out.write(0x80 | cp >> 12 & 0x3F);
                out.write(0x80 | cp >> 6 & 0x3F);
                out.write(0x80 | cp & 0x3F);
            }
        }
        return out.toByteArray();
    }

    static JObject result(Result r) {
        return new JObject(resultMembers(r));
    }

    private static Map<String, JsonValue> resultMembers(Result r) {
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
        return m;
    }

    /**
     * Reads the {@code request} member of {@code evaluate}. A member this binding does not define is malformed and
     * answered with an error; a member of the wrong type is an invalid request, which the evaluation denies.
     */
    private static final class RequestReader {
        final Request request;
        final boolean valid;

        RequestReader(JObject r, boolean withStatus) throws Malformed {
            members(r, withStatus ? Set.of("resource", "action", "parameters", "time", "timezone", "revoked")
                    : Set.of("resource", "action", "parameters", "time", "timezone"), false);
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
            return mandateText(req.get("mandate"));
        }
        if (!(req.get("mandate_base64") instanceof JString s)) {
            throw new Malformed("mandate_base64 is a string");
        }
        return base64(s.value());
    }

    /** A document passed as JSON text inside a string (a mandate or a key set), as its UTF-8 bytes. */
    private static byte[] mandateText(JsonValue v) throws Malformed {
        if (!(v instanceof JString s)) {
            throw new Malformed("documents are JSON text in a string");
        }
        return documentBytes(s.value());
    }

    /** The UTF-8 bytes of a document passed as JSON text inside a string. */
    static byte[] documentBytes(String text) {
        // A string with a lone surrogate has no UTF-8 form. getBytes would replace it with '?', which could turn an
        // invalid document into a valid one, so the document is passed on as bytes that are not UTF-8.
        try {
            ByteBuffer buf = StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(text));
            return Arrays.copyOf(buf.array(), buf.limit());
        } catch (CharacterCodingException e) {
            return new byte[] { (byte) 0xFF };
        }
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

    private static String optionalString(JObject o, String name) throws Malformed {
        JsonValue v = o.get(name);
        if (v == null) {
            return "";
        }
        if (!(v instanceof JString s)) {
            throw new Malformed(name + " is a string");
        }
        return s.value();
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
