// SPDX-License-Identifier: Apache-2.0

package io.github.smitopher.homemandate.harness;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.smitopher.homemandate.Mandate;
import io.github.smitopher.homemandate.Request;
import io.github.smitopher.homemandate.Result;
import io.github.smitopher.homemandate.Selection;
import io.github.smitopher.homemandate.json.JsonException;
import io.github.smitopher.homemandate.json.JsonParser;
import io.github.smitopher.homemandate.json.JsonValue;
import io.github.smitopher.homemandate.json.JsonValue.JArray;
import io.github.smitopher.homemandate.json.JsonValue.JBool;
import io.github.smitopher.homemandate.json.JsonValue.JObject;
import io.github.smitopher.homemandate.json.JsonValue.JString;

/**
 * The PDP of the HTTP binding of the test interface (SPEC-v0 section 10.3): the state that the control resource sets,
 * and the AuthZEN evaluation of section 6 against it. It holds test state only and never the household's mandates
 * (section 10.1).
 * <p>
 * Rate limits (section 6, "Rate limits") are not enforced: the control resource replaces the state before every
 * case, and the class {@code pdp} has no case for them. A PDP in operation that is apart from its PEP must enforce
 * them and keep the counts across a restart.
 *
 * @author Christopher Smith - Initial contribution
 */
public final class AuthZenPdp {

    /** An HTTP status and, unless the status is an error, the JSON body of the answer. */
    public record Answer(int status, JObject body) {
    }

    private record Resource(String category, List<String> areas, boolean critical) {
    }

    private record State(List<Selection.Stored> mandates, Map<String, Resource> directory, String time,
            String timezone) {
    }

    private final Selection selection = new Selection();
    private volatile State state = new State(List.of(), Map.of(), null, null);

    /**
     * {@code PUT <control>}: replaces the whole state. A body that is not of the form section 10.3 gives is refused
     * with 400 and leaves the state as it was.
     */
    public Answer control(byte[] body) {
        JsonValue parsed = parse(body);
        if (!(parsed instanceof JObject o) || !only(o, Set.of("mandates", "directory", "time", "timezone"))) {
            return new Answer(400, null);
        }
        if (o.has("mandates") && !(o.get("mandates") instanceof JArray)
                || o.has("directory") && !(o.get("directory") instanceof JArray)) {
            return new Answer(400, null);
        }
        List<Selection.Stored> mandates = new ArrayList<>();
        for (JsonValue v : items(o.get("mandates"))) {
            if (!(v instanceof JObject m) || !only(m, Set.of("mandate", "revoked"))
                    || !(m.get("mandate") instanceof JString text)
                    || m.has("revoked") && !(m.get("revoked") instanceof JBool)) {
                return new Answer(400, null);
            }
            boolean revoked = m.get("revoked") instanceof JBool b && b.value();
            mandates.add(new Selection.Stored(Harness.documentBytes(text.value()), revoked));
        }
        Map<String, Resource> directory = new HashMap<>();
        for (JsonValue v : items(o.get("directory"))) {
            Resource r = v instanceof JObject e ? resource(e) : null;
            if (r == null) {
                return new Answer(400, null);
            }
            directory.put(((JString) ((JObject) v).get("entity_id")).value(), r);
        }
        if (o.has("time") && !(o.get("time") instanceof JString)
                || o.has("timezone") && !(o.get("timezone") instanceof JString)) {
            return new Answer(400, null);
        }
        state = new State(List.copyOf(mandates), Map.copyOf(directory), string(o, "time"), string(o, "timezone"));
        return new Answer(204, null);
    }

    /**
     * {@code POST <authzen>/access/v1/evaluation}. The category, areas, critical marking, point in time and time zone
     * come from the state, so {@code resource.type}, {@code resource.properties} and {@code context} are ignored
     * (section 6).
     */
    public Answer evaluate(byte[] body) {
        if (!(parse(body) instanceof JObject req)) {
            return new Answer(400, null);
        }
        State s = state;
        JObject subject = req.get("subject") instanceof JObject o ? o : null;
        if (subject == null || !"agent".equals(string(subject, "type"))) {
            // Denied before any mandate is selected, so that no mandate is named (section 6, "Subject").
            return new Answer(200, response(new Selection.Outcome(invalidRequest(null), null)));
        }
        JObject properties = subject.get("properties") instanceof JObject p ? p : null;
        Selection.Subject who = new Selection.Subject(string(subject, "id"),
                properties == null ? null : string(properties, "principal"));

        boolean wellFormed = true;
        JObject resource = req.get("resource") instanceof JObject o ? o : null;
        String entityId = resource == null ? null : string(resource, "id");
        JObject action = req.get("action") instanceof JObject o ? o : null;
        Map<String, JsonValue> parameters = Map.of();
        if (action != null && action.has("properties")) {
            if (action.get("properties") instanceof JObject p) {
                parameters = p.members();
            } else {
                wellFormed = false;
            }
        }
        Resource known = entityId == null ? null : s.directory().get(entityId);
        Request request = new Request(entityId, known == null ? null : known.category(),
                known == null ? List.of() : known.areas(), known != null && known.critical(),
                action == null ? null : string(action, "name"), parameters, s.time(), s.timezone(), false);
        return new Answer(200, response(selection.select(s.mandates(), who, request, wellFormed)));
    }

    /** The AuthZEN response of section 6: {@code decision} and the result in {@code context}. */
    private static JObject response(Selection.Outcome outcome) {
        Result r = outcome.result();
        Map<String, JsonValue> context = new LinkedHashMap<>();
        context.put("outcome", new JString(r.decision().code()));
        context.put("reason", new JString(r.reason().code()));
        if (r.ruleId() != null) {
            context.put("rule_id", new JString(r.ruleId()));
        }
        if (r.approval() != null) {
            context.put("approval_timeout", new JString(r.approval().timeout()));
            context.put("approvers",
                    new JArray(r.approval().approvers().stream().<JsonValue> map(JString::new).toList()));
        }
        if (!r.enforced()) {
            context.put("enforced", new JBool(false));
        }
        if (r.confirm()) {
            context.put("confirm", new JBool(true));
        }
        if (outcome.selected() != null) {
            context.put("mandate_id", new JString(outcome.selected()));
        }
        if (r.mandateDigest() != null) {
            context.put("mandate_digest", new JString(r.mandateDigest()));
        }
        Map<String, JsonValue> m = new LinkedHashMap<>();
        m.put("decision", new JBool(r.decision() == Mandate.Decision.ALLOW));
        m.put("context", new JObject(context));
        return new JObject(m);
    }

    private static Result invalidRequest(String digest) {
        return new Result(Mandate.Decision.DENY, Result.Reason.INVALID_REQUEST, null, null, digest, true, false,
                List.of());
    }

    /** A directory entry: {@code entity_id}, {@code category}, {@code areas} and {@code critical}. */
    private static Resource resource(JObject e) {
        if (!only(e, Set.of("entity_id", "category", "areas", "critical")) || !(e.get("entity_id") instanceof JString)
                || e.has("category") && !(e.get("category") instanceof JString)
                || e.has("critical") && !(e.get("critical") instanceof JBool)
                || e.has("areas") && !(e.get("areas") instanceof JArray)) {
            return null;
        }
        List<String> areas = new ArrayList<>();
        for (JsonValue a : items(e.get("areas"))) {
            if (!(a instanceof JString area)) {
                return null;
            }
            areas.add(area.value());
        }
        return new Resource(string(e, "category"), List.copyOf(areas),
                e.get("critical") instanceof JBool b && b.value());
    }

    private static JsonValue parse(byte[] body) {
        try {
            return JsonParser.lenient(new String(body, StandardCharsets.UTF_8));
        } catch (JsonException e) {
            return null;
        }
    }

    private static boolean only(JObject o, Set<String> allowed) {
        return allowed.containsAll(o.members().keySet());
    }

    /** The items of an array; an absent member is empty, because the test tool omits empty arrays. */
    private static List<JsonValue> items(JsonValue v) {
        return v instanceof JArray a ? a.items() : List.of();
    }

    private static String string(JObject o, String name) {
        return o.get(name) instanceof JString s ? s.value() : null;
    }
}
