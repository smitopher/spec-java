/*
 * Copyright 2026 Christopher Smith
 * SPDX-License-Identifier: Apache-2.0
 */
package io.github.smitopher.homemandate;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import io.github.smitopher.homemandate.json.JsonValue;
import io.github.smitopher.homemandate.json.JsonValue.JArray;
import io.github.smitopher.homemandate.json.JsonValue.JObject;

/**
 * Succession of mandate versions (SPEC-v0 section 3.5): whether an offered mandate may replace a stored one with the
 * same {@code id}, and whether it then takes effect at once or only after a human of the household confirmed it.
 * <p>
 * The check of approvers the implementation does not know, which also requires a confirmation, depends on the
 * implementation's user management and is the caller's.
 *
 * @author Christopher Smith - Initial contribution
 */
public final class Succession {

    /** {@code confirm} is meaningful only when {@code accept} is true. */
    public record Outcome(boolean accept, boolean confirm) {
        static final Outcome REJECT = new Outcome(false, false);
    }

    /** Members whose difference never weakens a mandate. */
    private static final Set<String> IGNORED = Set.of("issuer", "version", "created_by", "created_at");

    private Succession() {
    }

    /**
     * @param stored the mandate held under the {@code id}, which took effect or is remembered
     * @param storedRevoked whether the household revoked it
     * @param offered the replacement
     */
    public static Outcome check(Mandate stored, boolean storedRevoked, Mandate offered) {
        if (!stored.id().equals(offered.id()) || !stored.clientId().equals(offered.clientId())
                || !stored.principal().equals(offered.principal())) {
            return Outcome.REJECT;
        }
        boolean ordered = stored.version() == null || (offered.version() != null
                && stored.issuer().equals(offered.issuer()) && offered.version() > stored.version());
        if (!ordered) {
            return Outcome.REJECT;
        }
        boolean confirm = storedRevoked || weakens(stored, offered) || switchesAuditModeOn(stored, storedRevoked, offered);
        return new Outcome(true, confirm);
    }

    /**
     * Audit mode is switched on when the offered mandate is in audit mode and no mandate with the same id in audit
     * mode is in force. A revoked predecessor is not in force.
     */
    private static boolean switchesAuditModeOn(Mandate stored, boolean storedRevoked, Mandate offered) {
        return offered.auditMode() && (storedRevoked || !stored.auditMode());
    }

    /** Every difference other than the narrowing ones section 3.5 lists is a weakening. */
    private static boolean weakens(Mandate stored, Mandate offered) {
        JObject a = stored.document();
        JObject b = offered.document();
        Set<String> names = new HashSet<>(a.members().keySet());
        names.addAll(b.members().keySet());
        for (String name : names) {
            if (IGNORED.contains(name) || same(a.get(name), b.get(name))) {
                continue;
            }
            boolean narrows = switch (name) {
                case "rules" -> rulesNarrow((JArray) a.get("rules"), (JArray) b.get("rules"));
                // Added, or moved earlier as a point in time.
                case "expires" -> offered.expires() != null && (stored.expires() == null
                        || !offered.expires().instant().isAfter(stored.expires().instant()));
                case "valid_from" -> !earlier(offered.validFrom().instant(), stored.validFrom().instant());
                case "limits" -> hourly(b) <= hourly(a);
                // Audit mode switched off; switching it on is handled with its own confirmation.
                case "enforce" -> !offered.auditMode();
                default -> false;
            };
            if (!narrows) {
                return true;
            }
        }
        return false;
    }

    private static boolean earlier(Instant x, Instant y) {
        return x.isBefore(y);
    }

    private static long hourly(JObject mandate) {
        return ((JsonValue.JNumber) ((JObject) mandate.get("limits")).get("max_actions_per_hour")).safeInteger();
    }

    /**
     * Rules are compared as wholes: a changed rule counts as removed and added. Removing an allow rule, adding a deny
     * rule and adding an ask rule without its own approval narrow; everything else weakens.
     */
    private static boolean rulesNarrow(JArray before, JArray after) {
        List<JsonValue> removed = new ArrayList<>(before.items());
        List<JsonValue> added = new ArrayList<>();
        for (JsonValue rule : after.items()) {
            JsonValue match = null;
            for (JsonValue old : removed) {
                if (JsonValue.jsonEquals(old, rule)) {
                    match = old;
                    break;
                }
            }
            if (match != null) {
                removed.remove(match);
            } else {
                added.add(rule);
            }
        }
        for (JsonValue rule : removed) {
            if (!"allow".equals(decision(rule))) {
                return false;
            }
        }
        for (JsonValue rule : added) {
            String decision = decision(rule);
            boolean ok = "deny".equals(decision) || ("ask".equals(decision) && !((JObject) rule).has("approval"));
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    private static String decision(JsonValue rule) {
        return ((JsonValue.JString) ((JObject) rule).get("decision")).value();
    }

    private static boolean same(JsonValue a, JsonValue b) {
        return a == null ? b == null : b != null && JsonValue.jsonEquals(a, b);
    }
}
