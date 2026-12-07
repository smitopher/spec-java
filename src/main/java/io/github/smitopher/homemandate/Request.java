// SPDX-License-Identifier: Apache-2.0

package io.github.smitopher.homemandate;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import io.github.smitopher.homemandate.json.JsonValue;

/**
 * The input of the evaluation as the PEP determines it (SPEC-v0 section 4). Only {@code entityId} and {@code action}
 * come from the agent; everything else comes from the PEP's directory, clock and mandate management.
 *
 * @param entityId the identifier under which the directory knows the resource; null if missing
 * @param category null if the directory does not contain the resource
 * @param areas the set of areas of the resource, possibly empty
 * @param critical whether the directory marks the resource as critical
 * @param parameters parameters of the action; each value should be an integer or a string
 * @param time the point in time as RFC 3339 text
 * @param timezone the household time zone (IANA), or null to use the offset of {@code time}
 * @param revoked whether the mandate's status is {@code revoked}
 * @author Christopher Smith - Initial contribution
 */
public record Request(String entityId, String category, List<String> areas, boolean critical, String action,
        Map<String, JsonValue> parameters, String time, String timezone, boolean revoked) {

    public Request {
        areas = List.copyOf(areas);
        parameters = Collections.unmodifiableMap(new LinkedHashMap<>(parameters));
    }
}
