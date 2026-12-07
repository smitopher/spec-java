// SPDX-License-Identifier: Apache-2.0

package io.github.smitopher.homemandate;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

import io.github.smitopher.homemandate.json.JsonValue;
import io.github.smitopher.homemandate.json.JsonValue.JArray;
import io.github.smitopher.homemandate.json.JsonValue.JBool;
import io.github.smitopher.homemandate.json.JsonValue.JNumber;
import io.github.smitopher.homemandate.json.JsonValue.JObject;
import io.github.smitopher.homemandate.json.JsonValue.JString;

/**
 * The rules of SPEC-v0 section 9.1 that the audit schemas cannot express, as condition 1 of section 9.4 lists them.
 * They are checked only on an entry that conforms to the schema of its version, so members have the types the schema
 * gives them.
 *
 * @author Christopher Smith - Initial contribution
 */
final class AuditEntryRules {

    /** Members that hold displayed text (section 3.1 item 8), as object and member. */
    private static final List<String[]> DISPLAYED = List.of(new String[] { "actor", "id" },
            new String[] { "agent", "display_name" }, new String[] { "approval", "by" },
            new String[] { "template", "name" }, new String[] { "approver", "id" });

    /** Pairs of a current and a former value that must differ wherever both are present: object, current, former. */
    private static final List<String[]> FORMER = List.of(
            new String[] { "directory", "entity_id", "previous_entity_id" },
            new String[] { "directory", "category", "previous_category" },
            new String[] { "mandate", "digest", "previous_digest" },
            new String[] { "template", "digest", "previous_digest" },
            new String[] { "config", "value", "previous_value" }, new String[] { "ct", "status", "previous_status" },
            new String[] { "relay", "status", "previous_status" }, new String[] { "relay", "level", "previous_level" });

    private final Vocabulary vocabulary;

    AuditEntryRules(Vocabulary vocabulary) {
        this.vocabulary = vocabulary;
    }

    boolean keeps(JObject entry) {
        for (String[] d : DISPLAYED) {
            String text = string(object(entry, d[0]), d[1]);
            if (text != null && !DisplayText.isValid(text)) {
                return false;
            }
        }
        for (String[] f : FORMER) {
            JObject o = object(entry, f[0]);
            if (o != null && o.has(f[1]) && o.has(f[2]) && JsonValue.jsonEquals(o.get(f[1]), o.get(f[2]))) {
                return false;
            }
        }
        JObject directory = object(entry, "directory");
        if (directory != null && "areas_changed".equals(string(directory, "change"))
                && set(directory.get("areas")).equals(set(directory.get("previous_areas")))) {
            return false;
        }
        long seq = integer(entry.get("seq"));
        JObject truncated = object(entry, "truncated");
        if (truncated != null && integer(truncated.get("up_to_seq")) >= seq) {
            return false;
        }
        JObject exported = object(entry, "exported");
        if (exported != null) {
            long from = integer(exported.get("from_seq"));
            long to = integer(exported.get("to_seq"));
            if (from > to || to >= seq) {
                return false;
            }
        }
        return keepsVocabulary(entry) && keepsConfig(object(entry, "config"));
    }

    /**
     * {@code vocabulary} against the category, and a {@code deny} that is not enforced against the vocabulary
     * (section 9.1). The vocabulary of an extension is not known here, so its actions are not checked.
     */
    private boolean keepsVocabulary(JObject entry) {
        JObject request = object(entry, "request");
        JObject resource = request == null ? null : object(request, "resource");
        String category = resource == null ? null : string(resource, "category");
        boolean known = category != null && vocabulary.hasCategory(category);
        JObject vocab = object(entry, "vocabulary");
        if (vocab != null && category != null && known != vocabulary.id().equals(string(vocab, "id"))) {
            return false;
        }
        JObject evaluation = object(entry, "evaluation");
        if (evaluation != null && evaluation.get("enforced") instanceof JBool b && !b.value()) {
            if (resource == null || category == null || !(resource.get("critical") instanceof JBool critical)) {
                return false;
            }
            String action = string(request, "action");
            if (critical.value() && !"read".equals(action)) {
                return false;
            }
            if (known) {
                Vocabulary.Action a = vocabulary.action(category, action);
                if (a == null || a.critical()) {
                    return false;
                }
            }
        }
        return true;
    }

    private static boolean keepsConfig(JObject config) {
        if (config == null) {
            return true;
        }
        String setting = string(config, "setting");
        for (String member : List.of("value", "previous_value")) {
            String value = string(config, member);
            if (value == null) {
                continue;
            }
            if ("public_origin".equals(setting) && !PublicOrigin.isOneForm(value)) {
                return false;
            }
            if ("trusted_proxy".equals(setting) && !IpPrefix.isCanonical(value)) {
                return false;
            }
        }
        return true;
    }

    private static JObject object(JObject o, String name) {
        return o != null && o.get(name) instanceof JObject v ? v : null;
    }

    private static String string(JObject o, String name) {
        return o != null && o.get(name) instanceof JString v ? v.value() : null;
    }

    private static long integer(JsonValue v) {
        return ((JNumber) v).safeInteger();
    }

    private static Set<String> set(JsonValue v) {
        Set<String> s = new HashSet<>();
        if (v instanceof JArray a) {
            a.items().forEach(i -> s.add(((JString) i).value()));
        }
        return s;
    }
}
