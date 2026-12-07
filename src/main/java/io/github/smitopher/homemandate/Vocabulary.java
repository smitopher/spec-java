// SPDX-License-Identifier: Apache-2.0

package io.github.smitopher.homemandate;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import io.github.smitopher.homemandate.json.JsonValue;
import io.github.smitopher.homemandate.json.JsonValue.JArray;
import io.github.smitopher.homemandate.json.JsonValue.JObject;

/**
 * Vocabulary v0 (SPEC-v0 section 5), read from the normative {@code vocabulary/v0.json}.
 *
 * @author Christopher Smith - Initial contribution
 */
public final class Vocabulary {

    public enum Type {
        INTEGER,
        STRING
    }

    /**
     * A parameter of an action. {@code minimum} and {@code maximum} are null where the vocabulary gives no range;
     * {@code values} is empty where it lists no permitted values.
     */
    public record Parameter(Type type, Long minimum, Long maximum, List<String> values, boolean required) {
        public Parameter {
            values = List.copyOf(values);
        }
    }

    public record Action(boolean critical, Map<String, Parameter> parameters, List<List<String>> requiredOneOf) {
        public Action {
            parameters = Collections.unmodifiableMap(new LinkedHashMap<>(parameters));
            requiredOneOf = List.copyOf(requiredOneOf.stream().<List<String>> map(List::copyOf).toList());
        }
    }

    /** The vocabulary of the v0 formats. */
    public static final Vocabulary V0 = load(Resources.json("vocabulary-v0.json"));

    private final String id;
    private final String version;
    private final Map<String, Map<String, Action>> categories;

    private Vocabulary(String id, String version, Map<String, Map<String, Action>> categories) {
        this.id = id;
        this.version = version;
        this.categories = categories;
    }

    public String id() {
        return id;
    }

    public String version() {
        return version;
    }

    public boolean hasCategory(String category) {
        return categories.containsKey(category);
    }

    /** Returns the action of the category, or null if the category or the action is unknown. */
    public Action action(String category, String action) {
        Map<String, Action> actions = categories.get(category);
        return actions == null ? null : actions.get(action);
    }

    public Iterable<String> categories() {
        return categories.keySet();
    }

    private static Vocabulary load(JObject file) {
        Map<String, Map<String, Action>> categories = new LinkedHashMap<>();
        JObject cats = (JObject) file.get("categories");
        for (Map.Entry<String, JsonValue> c : cats.members().entrySet()) {
            Map<String, Action> actions = new LinkedHashMap<>();
            JObject acts = (JObject) ((JObject) c.getValue()).get("actions");
            for (Map.Entry<String, JsonValue> a : acts.members().entrySet()) {
                actions.put(a.getKey(), action((JObject) a.getValue()));
            }
            categories.put(c.getKey(), actions);
        }
        return new Vocabulary(string(file.get("id")), string(file.get("version")), categories);
    }

    private static Action action(JObject a) {
        boolean critical = a.get("critical") instanceof JsonValue.JBool b && b.value();
        Map<String, Parameter> parameters = new LinkedHashMap<>();
        if (a.get("parameters") instanceof JObject ps) {
            for (Map.Entry<String, JsonValue> p : ps.members().entrySet()) {
                parameters.put(p.getKey(), parameter((JObject) p.getValue()));
            }
        }
        List<List<String>> oneOf = new ArrayList<>();
        if (a.get("required_one_of") instanceof JArray alternatives) {
            for (JsonValue alt : alternatives.items()) {
                oneOf.add(strings(alt));
            }
        }
        return new Action(critical, Map.copyOf(parameters), List.copyOf(oneOf));
    }

    private static Parameter parameter(JObject p) {
        Type type = "integer".equals(string(p.get("type"))) ? Type.INTEGER : Type.STRING;
        Long min = p.get("minimum") instanceof JsonValue.JNumber n ? n.safeInteger() : null;
        Long max = p.get("maximum") instanceof JsonValue.JNumber n ? n.safeInteger() : null;
        List<String> values = p.has("values") ? strings(p.get("values")) : List.of();
        boolean required = p.get("required") instanceof JsonValue.JBool b && b.value();
        return new Parameter(type, min, max, values, required);
    }

    private static String string(JsonValue v) {
        return ((JsonValue.JString) v).value();
    }

    private static List<String> strings(JsonValue v) {
        return ((JArray) v).items().stream().map(Vocabulary::string).toList();
    }
}
