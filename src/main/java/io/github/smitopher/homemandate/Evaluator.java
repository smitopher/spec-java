/*
 * Copyright 2026 Christopher Smith
 * SPDX-License-Identifier: Apache-2.0
 */
package io.github.smitopher.homemandate;

import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.smitopher.homemandate.Mandate.Approval;
import io.github.smitopher.homemandate.Mandate.Conditions;
import io.github.smitopher.homemandate.Mandate.Constraint;
import io.github.smitopher.homemandate.Mandate.Decision;
import io.github.smitopher.homemandate.Mandate.Rule;
import io.github.smitopher.homemandate.Mandate.Selector;
import io.github.smitopher.homemandate.Result.Reason;
import io.github.smitopher.homemandate.Timestamps.Timestamp;
import io.github.smitopher.homemandate.json.JsonValue;

/**
 * The evaluation rule of SPEC-v0 section 4: a pure function of a mandate and a request.
 *
 * @author Christopher Smith - Initial contribution
 */
public final class Evaluator {

    private static final int MAX_AREAS = 16;
    private static final int MAX_PARAMETERS = 16;

    private final Vocabulary vocabulary;

    public Evaluator(Vocabulary vocabulary) {
        this.vocabulary = vocabulary;
    }

    public Evaluator() {
        this(Vocabulary.V0);
    }

    /** The result for a document that is not a valid mandate (section 3.1): always {@code deny}. */
    public static Result invalidMandate() {
        return Result.deny(Reason.INVALID_MANDATE, null);
    }

    public Result evaluate(Mandate mandate, Request request) {
        String digest = mandate.digest();

        // Step 0: pre-check. The checks that need no vocabulary come first; invalid_request precedes the unknown_*
        // reasons (section 4.1), and the vocabulary checks presuppose a known category and action.
        Timestamp time = request.time() == null ? null : Timestamps.parse(request.time());
        ZoneId zone = null;
        if (request.timezone() != null) {
            zone = TimeZones.zone(request.timezone());
        }
        if (time == null || (request.timezone() != null && zone == null) || !genericRequestValid(request)) {
            return Result.deny(Reason.INVALID_REQUEST, digest);
        }
        if (request.category() == null) {
            return Result.deny(Reason.UNKNOWN_RESOURCE, digest);
        }
        if (!vocabulary.hasCategory(request.category())) {
            return Result.deny(Reason.UNKNOWN_CATEGORY, digest);
        }
        Vocabulary.Action action = vocabulary.action(request.category(), request.action());
        if (action == null) {
            return Result.deny(Reason.UNKNOWN_ACTION, digest);
        }
        if (!parametersFitVocabulary(action, request.parameters())) {
            return Result.deny(Reason.INVALID_REQUEST, digest);
        }

        // Step 1.
        Instant t = time.instant();
        if (request.revoked()) {
            return Result.deny(Reason.REVOKED, digest);
        }
        if (t.isBefore(mandate.validFrom().instant())) {
            return Result.deny(Reason.NOT_YET_VALID, digest);
        }
        if (mandate.expires() != null && !t.isBefore(mandate.expires().instant())) {
            return Result.deny(Reason.EXPIRED, digest);
        }

        // Step 2. Conditions are checked in household local time; without a time zone, the written local time.
        LocalDateTime local = zone != null ? LocalDateTime.ofInstant(t, zone) : time.written();
        List<Rule> matching = new ArrayList<>();
        for (Rule rule : mandate.rules()) {
            if (matches(rule, request, t, local)) {
                matching.add(rule);
            }
        }

        boolean critical = action.critical() || (request.critical() && !"read".equals(request.action()));

        // Step 3.
        if (matching.isEmpty()) {
            if (mandate.auditMode() && !critical) {
                return new Result(Decision.DENY, Reason.NO_MATCH, null, null, digest, false, false, List.of());
            }
            return Result.deny(Reason.NO_MATCH, digest);
        }

        // Step 4: deny over ask over allow.
        Decision decision = Decision.ALLOW;
        for (Rule r : matching) {
            if (r.decision().ordinal() > decision.ordinal()) {
                decision = r.decision();
            }
        }
        Rule decidingRule = first(matching, decision);
        Approval approval = approvalSettings(mandate, matching);

        switch (decision) {
            case DENY -> {
                if (mandate.auditMode() && !critical) {
                    // Step 6: not enforced, but a matching ask rule still asks for a confirmation.
                    boolean confirm = first(matching, Decision.ASK) != null;
                    return new Result(Decision.DENY, Reason.RULE, decidingRule.id(), confirm ? approval : null,
                            digest, false, confirm, List.of());
                }
                return new Result(Decision.DENY, Reason.RULE, decidingRule.id(), null, digest, true, false,
                        List.of());
            }
            case ASK -> {
                return new Result(Decision.ASK, Reason.RULE, decidingRule.id(), approval, digest, true, false,
                        List.of());
            }
            case ALLOW -> {
                // Step 5: protection class.
                if (critical) {
                    for (Rule r : matching) {
                        if (!r.allowCritical()) {
                            return new Result(Decision.ASK, Reason.CRITICAL_DEMOTION, r.id(), approval, digest, true,
                                    false, List.of());
                        }
                    }
                }
                List<String> limited = matching.stream().filter(Rule::hasLimits).map(Rule::id).toList();
                return new Result(Decision.ALLOW, Reason.RULE, decidingRule.id(), null, digest, true, false,
                        limited);
            }
        }
        throw new IllegalStateException();
    }

    private static Rule first(List<Rule> rules, Decision decision) {
        for (Rule r : rules) {
            if (r.decision() == decision) {
                return r;
            }
        }
        return null;
    }

    /** The approval of the first matching ask rule with one of its own, else that of the mandate (section 4.1). */
    private static Approval approvalSettings(Mandate mandate, List<Rule> matching) {
        for (Rule r : matching) {
            if (r.decision() == Decision.ASK && r.approval() != null) {
                return r.approval();
            }
        }
        return mandate.approval();
    }

    private static boolean genericRequestValid(Request request) {
        if (request.entityId() == null || !MandateParser.ENTITY_ID.matcher(request.entityId()).matches()) {
            return false;
        }
        if (request.action() == null) {
            return false;
        }
        List<String> areas = request.areas();
        if (areas.size() > MAX_AREAS) {
            return false;
        }
        Set<String> seen = new HashSet<>();
        for (String area : areas) {
            if (area == null || !MandateParser.AREA.matcher(area).matches() || !seen.add(area)) {
                return false;
            }
        }
        if (request.parameters().size() > MAX_PARAMETERS) {
            return false;
        }
        for (Map.Entry<String, JsonValue> p : request.parameters().entrySet()) {
            if (!MandateParser.PARAMETER_NAME.matcher(p.getKey()).matches() || parameterValue(p.getValue()) == null) {
                return false;
            }
        }
        return true;
    }

    /** Returns the value as {@link Long} or {@link String}, or null if it is neither a permitted integer nor string. */
    static Object parameterValue(JsonValue v) {
        if (v instanceof JsonValue.JNumber n) {
            return n.safeInteger();
        }
        if (v instanceof JsonValue.JString s && MandateParser.TEXT.matcher(s.value()).matches()) {
            return s.value();
        }
        return null;
    }

    /** Declared, type, range, permitted values, required and alternatives (section 4, step 0; section 4.5). */
    private static boolean parametersFitVocabulary(Vocabulary.Action action, Map<String, JsonValue> parameters) {
        for (Map.Entry<String, JsonValue> p : parameters.entrySet()) {
            Vocabulary.Parameter declared = action.parameters().get(p.getKey());
            if (declared == null) {
                return false;
            }
            Object v = parameterValue(p.getValue());
            if (declared.type() == Vocabulary.Type.INTEGER) {
                if (!(v instanceof Long i)) {
                    return false;
                }
                if ((declared.minimum() != null && i < declared.minimum())
                        || (declared.maximum() != null && i > declared.maximum())) {
                    return false;
                }
            } else {
                if (!(v instanceof String s)) {
                    return false;
                }
                if (!declared.values().isEmpty() && !declared.values().contains(s)) {
                    return false;
                }
            }
        }
        for (Map.Entry<String, Vocabulary.Parameter> d : action.parameters().entrySet()) {
            if (d.getValue().required() && !parameters.containsKey(d.getKey())) {
                return false;
            }
        }
        if (!action.requiredOneOf().isEmpty()) {
            Set<String> present = new HashSet<>();
            for (List<String> alternative : action.requiredOneOf()) {
                for (String name : alternative) {
                    if (parameters.containsKey(name)) {
                        present.add(name);
                    }
                }
            }
            boolean exactlyOne = false;
            for (List<String> alternative : action.requiredOneOf()) {
                if (present.equals(Set.copyOf(alternative))) {
                    exactlyOne = true;
                }
            }
            if (!exactlyOne) {
                return false;
            }
        }
        return true;
    }

    private static boolean matches(Rule rule, Request request, Instant t, LocalDateTime local) {
        return selects(rule.resource(), request)
                && (rule.actions().contains("*") || rule.actions().contains(request.action()))
                && (rule.validFrom() == null || !t.isBefore(rule.validFrom().instant()))
                && (rule.expires() == null || t.isBefore(rule.expires().instant()))
                && (rule.conditions() == null || conditionsHold(rule.conditions(), local))
                && constraintsHold(rule.constraints(), request.parameters());
    }

    private static boolean selects(Selector s, Request request) {
        if (s.any()) {
            return true;
        }
        return (s.entityId() == null || s.entityId().equals(request.entityId()))
                && (s.category() == null || s.category().equals(request.category()))
                && (s.area() == null || request.areas().contains(s.area()));
    }

    private static boolean conditionsHold(Conditions c, LocalDateTime local) {
        if (c.windowStart() >= 0) {
            int minute = local.getHour() * 60 + local.getMinute();
            boolean inside = c.windowStart() < c.windowEnd() ? minute >= c.windowStart() && minute < c.windowEnd()
                    : minute >= c.windowStart() || minute < c.windowEnd();
            if (!inside) {
                return false;
            }
        }
        if (c.weekdays() != null && !c.weekdays().contains(local.getDayOfWeek())) {
            return false;
        }
        if (c.dates() != null) {
            LocalDate day = local.toLocalDate();
            boolean inRange = false;
            for (LocalDate[] range : c.dates()) {
                if (!day.isBefore(range[0]) && !day.isAfter(range[1])) {
                    inRange = true;
                    break;
                }
            }
            if (!inRange) {
                return false;
            }
        }
        return true;
    }

    private static boolean constraintsHold(Map<String, Constraint> constraints, Map<String, JsonValue> parameters) {
        for (Map.Entry<String, Constraint> e : constraints.entrySet()) {
            JsonValue raw = parameters.get(e.getKey());
            if (raw == null) {
                return false;
            }
            Object v = parameterValue(raw);
            boolean ok = switch (e.getValue()) {
                case Constraint.Range r -> v instanceof Long i && (r.min() == null || i >= r.min())
                        && (r.max() == null || i <= r.max());
                case Constraint.OneOf o -> o.values().contains(v);
                case Constraint.NoneOf o -> !o.values().isEmpty() && o.values().get(0).getClass() == v.getClass()
                        && !o.values().contains(v);
            };
            if (!ok) {
                return false;
            }
        }
        return true;
    }
}
