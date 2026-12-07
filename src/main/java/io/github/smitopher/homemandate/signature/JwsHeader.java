// SPDX-License-Identifier: Apache-2.0

package io.github.smitopher.homemandate.signature;

import java.util.Set;

import io.github.smitopher.homemandate.json.JsonException;
import io.github.smitopher.homemandate.json.JsonParser;
import io.github.smitopher.homemandate.json.JsonValue;
import io.github.smitopher.homemandate.json.JsonValue.JObject;
import io.github.smitopher.homemandate.json.JsonValue.JString;

/**
 * The protected header of a JWS under SPEC-v0 section 7.1: base64url in its one spelling, at most 256 bytes, I-JSON,
 * and exactly the members {@code alg} and {@code kid}, compared after escapes are resolved. A key is never taken from
 * the header.
 *
 * @author Christopher Smith - Initial contribution
 */
record JwsHeader(String alg, String kid) {

    private static final int MAX_BYTES = 256;

    /** Returns the header, or null if it breaks a rule of section 7.1. */
    static JwsHeader parse(String segment) {
        byte[] header = Base64Url.decode(segment);
        if (header == null || header.length > MAX_BYTES) {
            return null;
        }
        JsonValue h;
        try {
            h = JsonParser.strict(header);
        } catch (JsonException e) {
            return null;
        }
        if (!(h instanceof JObject hdr) || !hdr.members().keySet().equals(Set.of("alg", "kid"))
                || !(hdr.get("alg") instanceof JString alg) || !(hdr.get("kid") instanceof JString kid)
                || !JwkSet.KID.matcher(kid.value()).matches()) {
            return null;
        }
        return new JwsHeader(alg.value(), kid.value());
    }
}
