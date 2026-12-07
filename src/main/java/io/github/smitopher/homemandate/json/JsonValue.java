// SPDX-License-Identifier: Apache-2.0

package io.github.smitopher.homemandate.json;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A parsed JSON value. Objects keep their members in document order; numbers keep their spelling and, where
 * {@link BigDecimal} can represent it, their value.
 *
 * @author Christopher Smith - Initial contribution
 */
public sealed interface JsonValue {

    /** Largest magnitude of an integer in a mandate or a request: 2^53 − 1 (SPEC-v0 section 3.1). */
    BigInteger MAX_SAFE = BigInteger.valueOf(9007199254740991L);

    /** Members in the order of the document, which {@link JsonWriter#compact} keeps. */
    record JObject(Map<String, JsonValue> members) implements JsonValue {
        public JObject {
            members = Collections.unmodifiableMap(new LinkedHashMap<>(members));
        }

        public JsonValue get(String name) {
            return members.get(name);
        }

        public boolean has(String name) {
            return members.containsKey(name);
        }
    }

    record JArray(List<JsonValue> items) implements JsonValue {
        public JArray {
            items = List.copyOf(items);
        }
    }

    record JString(String value) implements JsonValue {
    }

    /**
     * A number. {@code value} is null when the spelling has an exponent too large for {@link BigDecimal}; such a
     * number is never an integer of the permitted magnitude.
     */
    record JNumber(String text, BigDecimal value) implements JsonValue {

        /**
         * Returns the value if it is an integer of magnitude at most 2^53 − 1, compared by value, so that {@code 10},
         * {@code 10.0} and {@code 1e1} are the same integer (SPEC-v0 section 3.2); otherwise null.
         */
        public Long safeInteger() {
            BigDecimal v = value;
            if (v == null) {
                return null;
            }
            if (v.signum() == 0) {
                return 0L;
            }
            BigDecimal stripped = v.stripTrailingZeros();
            // Digits left of the decimal point; checked first so that 1e999999999 is never expanded.
            if (stripped.scale() > 0 || stripped.precision() - stripped.scale() > 16) {
                return null;
            }
            BigInteger i = stripped.toBigIntegerExact();
            return i.abs().compareTo(MAX_SAFE) <= 0 ? i.longValueExact() : null;
        }
    }

    record JBool(boolean value) implements JsonValue {
    }

    record JNull() implements JsonValue {
    }

    /**
     * JSON equality as JSON Schema defines it for {@code const} and {@code uniqueItems}: numbers by value, objects
     * regardless of member order.
     */
    static boolean jsonEquals(JsonValue a, JsonValue b) {
        if (a instanceof JNumber x && b instanceof JNumber y) {
            if (x.value() == null || y.value() == null) {
                return x.text().equals(y.text());
            }
            return x.value().compareTo(y.value()) == 0;
        }
        if (a instanceof JArray x && b instanceof JArray y) {
            if (x.items().size() != y.items().size()) {
                return false;
            }
            for (int i = 0; i < x.items().size(); i++) {
                if (!jsonEquals(x.items().get(i), y.items().get(i))) {
                    return false;
                }
            }
            return true;
        }
        if (a instanceof JObject x && b instanceof JObject y) {
            if (!x.members().keySet().equals(y.members().keySet())) {
                return false;
            }
            for (Map.Entry<String, JsonValue> e : x.members().entrySet()) {
                if (!jsonEquals(e.getValue(), y.members().get(e.getKey()))) {
                    return false;
                }
            }
            return true;
        }
        return a.equals(b);
    }
}
