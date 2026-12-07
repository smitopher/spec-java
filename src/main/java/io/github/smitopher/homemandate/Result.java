// SPDX-License-Identifier: Apache-2.0

package io.github.smitopher.homemandate;

import java.util.List;

import io.github.smitopher.homemandate.Mandate.Approval;
import io.github.smitopher.homemandate.Mandate.Decision;

/**
 * The result of an evaluation (SPEC-v0 section 4.1).
 *
 * @param ruleId null where section 4.1 provides none
 * @param approval the approval settings for {@code ask} and for a result that requires a confirmation; else null
 * @param mandateDigest null for {@code invalid_mandate} (and for selection results that name no mandate)
 * @param enforced false only for a {@code deny} that is not enforced (audit mode, section 4.6)
 * @param confirm true only for a {@code deny} that is not enforced and requires a confirmation
 * @param limitedRules for an {@code allow}, the matching rules with limits of their own; else empty
 * @author Christopher Smith - Initial contribution
 */
public record Result(Decision decision, Reason reason, String ruleId, Approval approval, String mandateDigest,
        boolean enforced, boolean confirm, List<String> limitedRules) {

    public Result {
        limitedRules = List.copyOf(limitedRules);
    }

    /** Reason codes in the order of precedence of section 4.1. */
    public enum Reason {
        NO_MANDATE,
        AMBIGUOUS_MANDATE,
        INVALID_MANDATE,
        INVALID_REQUEST,
        UNKNOWN_RESOURCE,
        UNKNOWN_CATEGORY,
        UNKNOWN_ACTION,
        REVOKED,
        NOT_YET_VALID,
        EXPIRED,
        NO_MATCH,
        CRITICAL_DEMOTION,
        RULE;

        public String code() {
            return name().toLowerCase(java.util.Locale.ROOT);
        }
    }

    static Result deny(Reason reason, String mandateDigest) {
        return new Result(Decision.DENY, reason, null, null, mandateDigest, true, false, List.of());
    }
}
