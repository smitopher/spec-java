// SPDX-License-Identifier: Apache-2.0

package io.github.smitopher.homemandate;

import java.time.DayOfWeek;
import java.time.LocalDate;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import io.github.smitopher.homemandate.Timestamps.Timestamp;
import io.github.smitopher.homemandate.json.JsonValue.JObject;

/**
 * A valid mandate (SPEC-v0 section 3). Instances come only from {@link MandateParser}, so every instance has passed
 * the checks of section 3.1.
 *
 * @param expires null if the mandate does not expire
 * @param issuer null without {@code issuer} and {@code version} (section 3.5)
 * @param version null without {@code issuer} and {@code version}
 * @param audience null without {@code audience}
 * @param digest {@code sha256:} and the hex SHA-256 of the canonical form (section 3.2)
 * @param document the parsed document, for the canonical form and for comparing versions (section 3.5)
 * @author Christopher Smith - Initial contribution
 */
public record Mandate(String id, String principal, String clientId, boolean auditMode, List<Rule> rules,
        Approval approval, Timestamp validFrom, Timestamp expires, String issuer, Long version, String audience,
        String digest, JObject document) {

    public Mandate {
        rules = List.copyOf(rules);
    }

    public enum Decision {
        ALLOW,
        ASK,
        DENY;

        public String code() {
            return name().toLowerCase(java.util.Locale.ROOT);
        }
    }

    public record Approval(String timeout, List<String> approvers) {
        public Approval {
            approvers = List.copyOf(approvers);
        }
    }

    /** A resource selector. Null fields are not given; {@code any} is given only alone. */
    public record Selector(String entityId, String category, String area, boolean any) {
    }

    /**
     * Conditions of a rule (section 4.2). {@code windowStart} and {@code windowEnd} are minutes of the day, or -1
     * without a {@code time_window}; {@code weekdays} and {@code dates} are null when not given.
     */
    public record Conditions(int windowStart, int windowEnd, Set<DayOfWeek> weekdays, List<LocalDate[]> dates) {
        public Conditions {
            weekdays = weekdays == null ? null : Set.copyOf(weekdays);
            dates = dates == null ? null : List.copyOf(dates);
        }
    }

    /** A constraint on a parameter (section 4.5). Values are {@link Long} or {@link String}. */
    public sealed interface Constraint {
        record Range(Long min, Long max) implements Constraint {
        }

        record OneOf(List<Object> values) implements Constraint {
            public OneOf {
                values = List.copyOf(values);
            }
        }

        record NoneOf(List<Object> values) implements Constraint {
            public NoneOf {
                values = List.copyOf(values);
            }
        }
    }

    /**
     * A rule. {@code actions} may contain {@code "*"}. Null for {@code validFrom}, {@code expires},
     * {@code conditions} and {@code approval} means not given; {@code constraints} is empty when not given.
     */
    public record Rule(String id, Selector resource, List<String> actions, Decision decision, Timestamp validFrom,
            Timestamp expires, Conditions conditions, Map<String, Constraint> constraints, boolean hasLimits,
            Approval approval, boolean allowCritical) {
        public Rule {
            actions = List.copyOf(actions);
            constraints = Collections.unmodifiableMap(new LinkedHashMap<>(constraints));
        }
    }
}
