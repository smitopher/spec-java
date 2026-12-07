/*
 * Copyright 2026 Christopher Smith
 * SPDX-License-Identifier: Apache-2.0
 */
package io.github.smitopher.homemandate;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.DayOfWeek;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import io.github.smitopher.homemandate.Mandate.Approval;
import io.github.smitopher.homemandate.Mandate.Conditions;
import io.github.smitopher.homemandate.Mandate.Constraint;
import io.github.smitopher.homemandate.Mandate.Decision;
import io.github.smitopher.homemandate.Mandate.Rule;
import io.github.smitopher.homemandate.Mandate.Selector;
import io.github.smitopher.homemandate.Timestamps.Timestamp;
import io.github.smitopher.homemandate.json.JsonException;
import io.github.smitopher.homemandate.json.JsonParser;
import io.github.smitopher.homemandate.json.JsonValue;
import io.github.smitopher.homemandate.json.JsonValue.JArray;
import io.github.smitopher.homemandate.json.JsonValue.JNumber;
import io.github.smitopher.homemandate.json.JsonValue.JObject;
import io.github.smitopher.homemandate.json.JsonValue.JString;
import io.github.smitopher.homemandate.json.JsonWriter;

/**
 * Reads a mandate and checks that it is valid: the schema {@code schema/mandate-v0.schema.json} and the additional
 * rules of SPEC-v0 section 3.1. The schema is implemented by hand rather than with a general JSON Schema validator,
 * so that every keyword is checked exactly as the specification asks (formats asserted, lengths in code points,
 * patterns matched against the whole string).
 *
 * @author Christopher Smith - Initial contribution
 */
public final class MandateParser {

    /** Greatest size of a mandate document in bytes of UTF-8 (section 3.1 item 5). */
    public static final int MAX_BYTES = 262_144;

    public static final String TYPE = "https://home-mandate.org/mandate/v0";

    static final Pattern ENTITY_ID = Pattern.compile("[!-~]{1,255}");
    static final Pattern AREA = Pattern.compile("[!-~]{1,64}");
    static final Pattern PARAMETER_NAME = Pattern.compile("[a-z][a-z0-9_]{0,63}");
    static final Pattern TEXT = Pattern.compile("[!-~]{1,64}");
    static final Pattern PRINCIPAL = Pattern.compile("(household|person):[A-Za-z0-9_-]{1,64}");

    private static final Pattern MANDATE_ID = Pattern.compile("[A-Za-z0-9_-]{4,64}");
    private static final Pattern RULE_ID = Pattern.compile("[A-Za-z0-9_-]{1,64}");
    private static final Pattern EXTENSION_CATEGORY = Pattern.compile("[a-z][a-z0-9_-]{0,31}:[a-z][a-z0-9_]{0,31}");
    private static final Pattern ACTION = Pattern.compile("\\*|[a-z][a-z0-9_]{0,63}");
    private static final Pattern TIME_WINDOW = Pattern
            .compile("([01][0-9]|2[0-3]):([0-5][0-9])-([01][0-9]|2[0-3]):([0-5][0-9])");
    private static final Pattern DURATION = Pattern.compile("PT([0-9]{1,5}H)?([0-9]{1,5}M)?([0-9]{1,5}S)?");
    private static final Pattern URI_HTTPS_PREFIX = Pattern.compile("https:[!-~]*");
    private static final Pattern URI_HTTPS = Pattern
            .compile("https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?/[A-Za-z0-9._~%!$&'()*+,;=:/?-]*");
    private static final Pattern URI_OTHER = Pattern.compile("[a-z][a-z0-9+.-]{0,31}:[A-Za-z0-9._~:/-]{1,256}");
    private static final Pattern URI_HTTP_PREFIX = Pattern.compile("http:[!-~]*");
    private static final Pattern URI_DOT_SEGMENT = Pattern.compile("[!-~]*/[.][.]?([/?][!-~]*)?");

    private static final Set<String> MANDATE_MEMBERS = Set.of("type", "id", "name", "principal", "agent", "enforce",
            "rules", "default", "approval", "limits", "valid_from", "expires", "issuer", "audience", "version",
            "created_by", "created_at");
    private static final List<String> MANDATE_REQUIRED = List.of("type", "id", "principal", "agent", "rules",
            "default", "approval", "limits", "valid_from", "created_by", "created_at");
    private static final Set<String> RULE_MEMBERS = Set.of("id", "resource", "actions", "decision", "note",
            "valid_from", "expires", "conditions", "constraints", "limits", "approval", "allow_critical");
    private static final List<String> WEEKDAYS = List.of("mon", "tue", "wed", "thu", "fri", "sat", "sun");

    private final Vocabulary vocabulary;

    public MandateParser(Vocabulary vocabulary) {
        this.vocabulary = vocabulary;
    }

    public MandateParser() {
        this(Vocabulary.V0);
    }

    /** Thrown for a document that is not a valid mandate; the message says which rule it breaks. */
    public static final class InvalidMandateException extends Exception {
        private static final long serialVersionUID = 1L;

        InvalidMandateException(String message) {
            super(message);
        }
    }

    /** Parses and validates the bytes of a document as it is received or stored. */
    public Mandate parse(byte[] document) throws InvalidMandateException {
        if (document.length > MAX_BYTES) {
            throw new InvalidMandateException("larger than 256 KiB");
        }
        JsonValue root;
        try {
            root = JsonParser.strict(document);
        } catch (JsonException e) {
            throw new InvalidMandateException("not I-JSON: " + e.getMessage());
        }
        return validate(root);
    }

    public Mandate parse(String document) throws InvalidMandateException {
        return parse(document.getBytes(StandardCharsets.UTF_8));
    }

    /** Computes the digest of section 3.2 over the canonical form of a parsed document. */
    public static String digest(JsonValue mandate) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256")
                    .digest(JsonWriter.canonical(mandate).getBytes(StandardCharsets.UTF_8));
            return "sha256:" + HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required of every Java runtime", e);
        }
    }

    private Mandate validate(JsonValue rootValue) throws InvalidMandateException {
        JObject root = object(rootValue, "mandate");
        members(root, MANDATE_MEMBERS, MANDATE_REQUIRED, "mandate");
        if (!(root.get("type") instanceof JString t) || !TYPE.equals(t.value())) {
            throw invalid("type");
        }
        String id = matching(root.get("id"), MANDATE_ID, "id");
        if (root.has("name")) {
            displayed(root.get("name"), 1, 64, "name");
        }
        String principal = matching(root.get("principal"), PRINCIPAL, "principal");

        JObject agent = object(root.get("agent"), "agent");
        members(agent, Set.of("client_id", "display_name"), List.of("client_id", "display_name"), "agent");
        String clientId = uri(agent.get("client_id"), "agent.client_id");
        displayed(agent.get("display_name"), 1, 80, "agent.display_name");

        boolean auditMode = false;
        if (root.has("enforce")) {
            if (!(root.get("enforce") instanceof JsonValue.JBool b) || b.value()) {
                throw invalid("enforce is present only as false");
            }
            auditMode = true;
        }
        if (!(root.get("default") instanceof JString d) || !"deny".equals(d.value())) {
            throw invalid("default");
        }
        Approval approval = approval(root.get("approval"), "approval");

        JObject limits = object(root.get("limits"), "limits");
        members(limits, Set.of("max_actions_per_hour"), List.of("max_actions_per_hour"), "limits");
        integer(limits.get("max_actions_per_hour"), 1, 1000, "limits.max_actions_per_hour");

        Timestamp validFrom = dateTime(root.get("valid_from"), "valid_from");
        Timestamp expires = root.has("expires") ? dateTime(root.get("expires"), "expires") : null;
        if (expires != null && !expires.instant().isAfter(validFrom.instant())) {
            throw invalid("expires is not later than valid_from");
        }
        if (root.has("issuer") != root.has("version")) {
            throw invalid("issuer and version appear together");
        }
        String issuer = null;
        Long version = null;
        if (root.has("issuer")) {
            issuer = uri(root.get("issuer"), "issuer");
            version = integer(root.get("version"), 1, JsonValue.MAX_SAFE.longValueExact(), "version");
        }
        String audience = root.has("audience") ? uri(root.get("audience"), "audience") : null;
        displayed(root.get("created_by"), 1, 128, "created_by");
        dateTime(root.get("created_at"), "created_at");

        JArray rulesArray = array(root.get("rules"), "rules");
        if (rulesArray.items().size() > 200) {
            throw invalid("more than 200 rules");
        }
        List<Rule> rules = new ArrayList<>();
        Set<String> ruleIds = new HashSet<>();
        for (JsonValue r : rulesArray.items()) {
            Rule rule = rule(r);
            if (!ruleIds.add(rule.id())) {
                throw invalid("rule id " + rule.id() + " appears twice");
            }
            rules.add(rule);
        }
        return new Mandate(id, principal, clientId, auditMode, List.copyOf(rules), approval, validFrom, expires,
                issuer, version, audience, digest(root), root);
    }

    private Rule rule(JsonValue value) throws InvalidMandateException {
        JObject r = object(value, "rule");
        members(r, RULE_MEMBERS, List.of("id", "resource", "actions", "decision"), "rule");
        String id = matching(r.get("id"), RULE_ID, "rule id");
        String where = "rule " + id;
        Selector selector = selector(r.get("resource"), where);

        JArray actionsArray = array(r.get("actions"), where + " actions");
        if (actionsArray.items().isEmpty()) {
            throw invalid(where + " has no actions");
        }
        unique(actionsArray, where + " actions");
        List<String> actions = new ArrayList<>();
        for (JsonValue a : actionsArray.items()) {
            actions.add(matching(a, ACTION, where + " action"));
        }
        boolean wildcard = actions.contains("*");

        String decisionText = string(r.get("decision"), where + " decision");
        Decision decision = switch (decisionText) {
            case "allow" -> Decision.ALLOW;
            case "ask" -> Decision.ASK;
            case "deny" -> Decision.DENY;
            default -> throw invalid(where + " decision");
        };
        if (r.has("note")) {
            displayed(r.get("note"), 1, 200, where + " note");
        }
        Timestamp validFrom = r.has("valid_from") ? dateTime(r.get("valid_from"), where + " valid_from") : null;
        Timestamp expires = r.has("expires") ? dateTime(r.get("expires"), where + " expires") : null;
        if (validFrom != null && expires != null && !expires.instant().isAfter(validFrom.instant())) {
            throw invalid(where + " expires is not later than valid_from");
        }
        Conditions conditions = r.has("conditions") ? conditions(r.get("conditions"), where) : null;

        Approval approval = null;
        if (r.has("approval")) {
            if (decision != Decision.ASK) {
                throw invalid(where + " has approval without ask");
            }
            approval = approval(r.get("approval"), where + " approval");
        }
        boolean allowCritical = false;
        if (r.has("allow_critical")) {
            if (!(r.get("allow_critical") instanceof JsonValue.JBool b) || !b.value()) {
                throw invalid(where + " allow_critical is present only as true");
            }
            if (decision != Decision.ALLOW || wildcard) {
                throw invalid(where + " allow_critical needs allow and listed actions");
            }
            allowCritical = true;
        }
        boolean hasLimits = false;
        if (r.has("limits")) {
            if (decision != Decision.ALLOW) {
                throw invalid(where + " has limits without allow");
            }
            ruleLimits(r.get("limits"), where);
            hasLimits = true;
        }

        checkActions(selector, actions, where);

        Map<String, Constraint> constraints = Map.of();
        if (r.has("constraints")) {
            if (decision != Decision.ALLOW || wildcard) {
                throw invalid(where + " constraints need allow and listed actions");
            }
            constraints = constraints(r.get("constraints"), where);
            checkConstraintsFit(selector, actions, constraints, where);
        }
        return new Rule(id, selector, List.copyOf(actions), decision, validFrom, expires, conditions, constraints,
                hasLimits, approval, allowCritical);
    }

    private Selector selector(JsonValue value, String where) throws InvalidMandateException {
        JObject s = object(value, where + " resource");
        members(s, Set.of("entity_id", "category", "area", "any"), List.of(), where + " resource");
        if (s.members().isEmpty()) {
            throw invalid(where + " resource is empty");
        }
        boolean any = false;
        if (s.has("any")) {
            if (!(s.get("any") instanceof JsonValue.JBool b) || !b.value()) {
                throw invalid(where + " any is present only as true");
            }
            if (s.members().size() > 1) {
                throw invalid(where + " any stands alone");
            }
            any = true;
        }
        String entityId = s.has("entity_id") ? matching(s.get("entity_id"), ENTITY_ID, where + " entity_id") : null;
        String area = s.has("area") ? matching(s.get("area"), AREA, where + " area") : null;
        String category = null;
        if (s.has("category")) {
            category = string(s.get("category"), where + " category");
            if (!vocabulary.hasCategory(category) && !EXTENSION_CATEGORY.matcher(category).matches()) {
                throw invalid(where + " category " + category);
            }
        }
        return new Selector(entityId, category, area, any);
    }

    /** Section 3.1 item 4. */
    private void checkActions(Selector selector, List<String> actions, String where)
            throws InvalidMandateException {
        String category = selector.category();
        if (category != null && !vocabulary.hasCategory(category)) {
            // An extension category: validity must not depend on which extensions are known.
            return;
        }
        for (String action : actions) {
            if ("*".equals(action)) {
                continue;
            }
            boolean known = category != null ? vocabulary.action(category, action) != null : inAnyCategory(action);
            if (!known) {
                throw invalid(where + " action " + action + " is not in the vocabulary");
            }
        }
    }

    private boolean inAnyCategory(String action) {
        for (String c : vocabulary.categories()) {
            if (vocabulary.action(c, action) != null) {
                return true;
            }
        }
        return false;
    }

    private Conditions conditions(JsonValue value, String where) throws InvalidMandateException {
        JObject c = object(value, where + " conditions");
        members(c, Set.of("time_window", "weekdays", "dates"), List.of(), where + " conditions");
        if (c.members().isEmpty()) {
            throw invalid(where + " conditions are empty");
        }
        int start = -1;
        int end = -1;
        if (c.has("time_window")) {
            String tw = string(c.get("time_window"), where + " time_window");
            var m = TIME_WINDOW.matcher(tw);
            if (!m.matches()) {
                throw invalid(where + " time_window");
            }
            start = Integer.parseInt(m.group(1)) * 60 + Integer.parseInt(m.group(2));
            end = Integer.parseInt(m.group(3)) * 60 + Integer.parseInt(m.group(4));
            if (start == end) {
                throw invalid(where + " time_window starts where it ends");
            }
        }
        Set<DayOfWeek> weekdays = null;
        if (c.has("weekdays")) {
            JArray days = array(c.get("weekdays"), where + " weekdays");
            if (days.items().isEmpty()) {
                throw invalid(where + " weekdays are empty");
            }
            unique(days, where + " weekdays");
            weekdays = EnumSet.noneOf(DayOfWeek.class);
            for (JsonValue d : days.items()) {
                int i = d instanceof JString s ? WEEKDAYS.indexOf(s.value()) : -1;
                if (i < 0) {
                    throw invalid(where + " weekday");
                }
                weekdays.add(DayOfWeek.of(i + 1));
            }
        }
        List<LocalDate[]> dates = null;
        if (c.has("dates")) {
            JArray ranges = array(c.get("dates"), where + " dates");
            if (ranges.items().isEmpty() || ranges.items().size() > 16) {
                throw invalid(where + " dates has 1 to 16 ranges");
            }
            unique(ranges, where + " dates");
            dates = new ArrayList<>();
            for (JsonValue rv : ranges.items()) {
                JObject range = object(rv, where + " date range");
                members(range, Set.of("from", "to"), List.of("from", "to"), where + " date range");
                LocalDate from = date(range.get("from"), where + " from");
                LocalDate to = date(range.get("to"), where + " to");
                if (from.isAfter(to)) {
                    throw invalid(where + " date range from is after to");
                }
                dates.add(new LocalDate[] { from, to });
            }
        }
        return new Conditions(start, end, weekdays, dates == null ? null : List.copyOf(dates));
    }

    private Map<String, Constraint> constraints(JsonValue value, String where) throws InvalidMandateException {
        JObject c = object(value, where + " constraints");
        int n = c.members().size();
        if (n < 1 || n > 16) {
            throw invalid(where + " constraints have 1 to 16 members");
        }
        Map<String, Constraint> out = new LinkedHashMap<>();
        for (Map.Entry<String, JsonValue> e : c.members().entrySet()) {
            if (!PARAMETER_NAME.matcher(e.getKey()).matches()) {
                throw invalid(where + " constraint name " + e.getKey());
            }
            out.put(e.getKey(), constraint(e.getValue(), where + " constraint " + e.getKey()));
        }
        return out;
    }

    private Constraint constraint(JsonValue value, String where) throws InvalidMandateException {
        JObject c = object(value, where);
        if (c.has("one_of") || c.has("none_of")) {
            boolean oneOf = c.has("one_of");
            String name = oneOf ? "one_of" : "none_of";
            if (c.members().size() != 1) {
                throw invalid(where + " " + name + " stands alone");
            }
            JArray list = array(c.get(name), where + " " + name);
            int n = list.items().size();
            if (n < 1 || n > 32) {
                throw invalid(where + " " + name + " has 1 to 32 values");
            }
            unique(list, where + " " + name);
            List<Object> values = constraintValues(list, where + " " + name);
            return oneOf ? new Constraint.OneOf(values) : new Constraint.NoneOf(values);
        }
        members(c, Set.of("min", "max"), List.of(), where);
        if (c.members().isEmpty()) {
            throw invalid(where + " is empty");
        }
        Long min = c.has("min") ? limit(c.get("min"), where + " min") : null;
        Long max = c.has("max") ? limit(c.get("max"), where + " max") : null;
        if (min != null && max != null && min > max) {
            throw invalid(where + " min is greater than max");
        }
        return new Constraint.Range(min, max);
    }

    /** All values are integers, or all are strings of the form of a string parameter. */
    private List<Object> constraintValues(JArray list, String where) throws InvalidMandateException {
        List<Object> values = new ArrayList<>();
        boolean integers = list.items().get(0) instanceof JNumber;
        for (JsonValue v : list.items()) {
            if (integers) {
                values.add(limit(v, where));
            } else {
                values.add(matching(v, TEXT, where));
            }
        }
        return List.copyOf(values);
    }

    private static Long limit(JsonValue v, String where) throws InvalidMandateException {
        Long i = v instanceof JNumber n ? n.safeInteger() : null;
        if (i == null) {
            throw invalid(where + " is an integer of magnitude at most 2^53 - 1");
        }
        return i;
    }

    /** Section 3.1 item 10: every constraint fits a parameter of every action of the rule. */
    private void checkConstraintsFit(Selector selector, List<String> actions, Map<String, Constraint> constraints,
            String where) throws InvalidMandateException {
        String category = selector.category();
        if (category != null && !vocabulary.hasCategory(category)) {
            return;
        }
        for (Map.Entry<String, Constraint> e : constraints.entrySet()) {
            for (String action : actions) {
                boolean fits = false;
                if (category != null) {
                    fits = fits(vocabulary.action(category, action), e.getKey(), e.getValue());
                } else {
                    for (String c : vocabulary.categories()) {
                        if (fits(vocabulary.action(c, action), e.getKey(), e.getValue())) {
                            fits = true;
                            break;
                        }
                    }
                }
                if (!fits) {
                    throw invalid(where + " constraint " + e.getKey() + " fits no parameter of " + action);
                }
            }
        }
    }

    private static boolean fits(Vocabulary.Action action, String name, Constraint constraint) {
        if (action == null) {
            return false;
        }
        Vocabulary.Parameter p = action.parameters().get(name);
        if (p == null) {
            return false;
        }
        return switch (constraint) {
            case Constraint.Range r -> p.type() == Vocabulary.Type.INTEGER;
            case Constraint.OneOf o -> valuesFit(p, o.values());
            case Constraint.NoneOf o -> valuesFit(p, o.values());
        };
    }

    private static boolean valuesFit(Vocabulary.Parameter p, List<Object> values) {
        for (Object v : values) {
            if (p.type() == Vocabulary.Type.INTEGER ? !(v instanceof Long) : !(v instanceof String)) {
                return false;
            }
            if (v instanceof String s && !p.values().isEmpty() && !p.values().contains(s)) {
                return false;
            }
        }
        return true;
    }

    private static void ruleLimits(JsonValue value, String where) throws InvalidMandateException {
        JObject l = object(value, where + " limits");
        members(l, Set.of("max_actions_per_hour", "max_actions_per_day", "min_interval"), List.of(),
                where + " limits");
        if (l.members().isEmpty()) {
            throw invalid(where + " limits are empty");
        }
        if (l.has("max_actions_per_hour")) {
            integer(l.get("max_actions_per_hour"), 1, 1000, where + " max_actions_per_hour");
        }
        if (l.has("max_actions_per_day")) {
            integer(l.get("max_actions_per_day"), 1, 24000, where + " max_actions_per_day");
        }
        if (l.has("min_interval")) {
            long s = duration(l.get("min_interval"), where + " min_interval");
            if (s < 1 || s > 86_400) {
                throw invalid(where + " min_interval is 1 second to 24 hours");
            }
        }
    }

    private static Approval approval(JsonValue value, String where) throws InvalidMandateException {
        JObject a = object(value, where);
        members(a, Set.of("timeout", "approvers"), List.of("timeout", "approvers"), where);
        String timeout = string(a.get("timeout"), where + " timeout");
        long s = duration(a.get("timeout"), where + " timeout");
        if (s < 10 || s > 3600) {
            throw invalid(where + " timeout is 10 seconds to 1 hour");
        }
        JArray list = array(a.get("approvers"), where + " approvers");
        if (list.items().isEmpty()) {
            throw invalid(where + " has no approvers");
        }
        unique(list, where + " approvers");
        List<String> approvers = new ArrayList<>();
        for (JsonValue v : list.items()) {
            approvers.add(displayed(v, 1, 128, where + " approver"));
        }
        return new Approval(timeout, List.copyOf(approvers));
    }

    private static long duration(JsonValue v, String where) throws InvalidMandateException {
        String s = string(v, where);
        if (s.length() < 4 || !DURATION.matcher(s).matches()) {
            throw invalid(where + " is not a duration PT[nH][nM][nS]");
        }
        return Timestamps.parseDuration(s);
    }

    private static String uri(JsonValue v, String where) throws InvalidMandateException {
        String s = string(v, where);
        if (s.codePointCount(0, s.length()) > 512) {
            throw invalid(where + " is longer than 512 characters");
        }
        boolean ok;
        if (URI_HTTPS_PREFIX.matcher(s).matches()) {
            ok = URI_HTTPS.matcher(s).matches();
        } else {
            ok = URI_OTHER.matcher(s).matches() && !URI_HTTP_PREFIX.matcher(s).matches();
        }
        if (!ok || URI_DOT_SEGMENT.matcher(s).matches()) {
            throw invalid(where + " is not a permitted URI");
        }
        return s;
    }

    private static Timestamp dateTime(JsonValue v, String where) throws InvalidMandateException {
        Timestamp t = Timestamps.parse(string(v, where));
        if (t == null) {
            throw invalid(where + " is not a permitted RFC 3339 date-time");
        }
        return t;
    }

    private static LocalDate date(JsonValue v, String where) throws InvalidMandateException {
        LocalDate d = Timestamps.parseDate(string(v, where));
        if (d == null) {
            throw invalid(where + " is not a permitted RFC 3339 full-date");
        }
        return d;
    }

    private static String displayed(JsonValue v, int min, int max, String where) throws InvalidMandateException {
        String s = string(v, where);
        int n = s.codePointCount(0, s.length());
        if (n < min || n > max) {
            throw invalid(where + " has " + min + " to " + max + " characters");
        }
        if (!DisplayText.isValid(s)) {
            throw invalid(where + " is not permitted displayed text");
        }
        return s;
    }

    private static long integer(JsonValue v, long min, long max, String where) throws InvalidMandateException {
        Long i = v instanceof JNumber n ? n.safeInteger() : null;
        if (i == null || i < min || i > max) {
            throw invalid(where + " is an integer from " + min + " to " + max);
        }
        return i;
    }

    private static String matching(JsonValue v, Pattern p, String where) throws InvalidMandateException {
        String s = string(v, where);
        if (!p.matcher(s).matches()) {
            throw invalid(where + " does not match " + p.pattern());
        }
        return s;
    }

    private static String string(JsonValue v, String where) throws InvalidMandateException {
        if (v instanceof JString s) {
            return s.value();
        }
        throw invalid(where + " is a string");
    }

    private static JObject object(JsonValue v, String where) throws InvalidMandateException {
        if (v instanceof JObject o) {
            return o;
        }
        throw invalid(where + " is an object");
    }

    private static JArray array(JsonValue v, String where) throws InvalidMandateException {
        if (v instanceof JArray a) {
            return a;
        }
        throw invalid(where + " is an array");
    }

    private static void members(JObject o, Set<String> allowed, List<String> required, String where)
            throws InvalidMandateException {
        for (String name : o.members().keySet()) {
            if (!allowed.contains(name)) {
                throw invalid(where + " has unknown member " + name);
            }
        }
        for (String name : required) {
            if (!o.has(name)) {
                throw invalid(where + " lacks " + name);
            }
        }
    }

    private static void unique(JArray a, String where) throws InvalidMandateException {
        List<JsonValue> items = a.items();
        for (int i = 0; i < items.size(); i++) {
            for (int j = i + 1; j < items.size(); j++) {
                if (JsonValue.jsonEquals(items.get(i), items.get(j))) {
                    throw invalid(where + " has a duplicate");
                }
            }
        }
    }

    private static InvalidMandateException invalid(String message) {
        return new InvalidMandateException(message);
    }
}
