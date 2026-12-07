// SPDX-License-Identifier: Apache-2.0

package io.github.smitopher.homemandate.signature;

import java.util.HashMap;
import java.util.Map;
import java.util.regex.Pattern;

import io.github.smitopher.homemandate.json.JsonException;
import io.github.smitopher.homemandate.json.JsonParser;
import io.github.smitopher.homemandate.json.JsonValue;
import io.github.smitopher.homemandate.json.JsonValue.JArray;
import io.github.smitopher.homemandate.json.JsonValue.JObject;
import io.github.smitopher.homemandate.json.JsonValue.JString;

/**
 * A JWK Set of trusted public keys (RFC 7517) under the rules of SPEC-v0 section 7.1. A key set with any key that
 * cannot be used verifies nothing: a verifier that skipped part of it would trust less or more than the household
 * configured.
 *
 * @author Christopher Smith - Initial contribution
 */
final class JwkSet {

    /** Greatest size of a key set in bytes (section 7.1). */
    static final int MAX_BYTES = 65_536;

    static final Pattern KID = Pattern.compile("[A-Za-z0-9._-]{1,64}");

    enum Type {
        ED25519,
        P256
    }

    /**
     * A usable key. {@code onCurve} is false for a key whose point is not on its curve: it verifies nothing, but it
     * does not make the key set unusable.
     */
    record Key(Type type, byte[] x, byte[] y, boolean onCurve) {

        /** Whether the signature over the message verifies with this key, by the algorithm of its type. */
        boolean verify(byte[] message, byte[] signature) {
            if (!onCurve) {
                return false;
            }
            return type == Type.ED25519 ? Ed25519.verify(x, message, signature) : P256.verify(x, y, message, signature);
        }
    }

    /** The empty set that verifies nothing, for a key set that cannot be used. */
    static final JwkSet UNUSABLE = new JwkSet(Map.of(), false);

    private final Map<String, Key> keys;
    private final boolean usable;

    private JwkSet(Map<String, Key> keys, boolean usable) {
        this.keys = keys;
        this.usable = usable;
    }

    boolean usable() {
        return usable;
    }

    /** Returns the key with this {@code kid}, or null. */
    Key key(String kid) {
        return keys.get(kid);
    }

    static JwkSet parse(byte[] document) {
        if (document.length > MAX_BYTES) {
            return UNUSABLE;
        }
        JsonValue root;
        try {
            root = JsonParser.strict(document);
        } catch (JsonException e) {
            return UNUSABLE;
        }
        if (!(root instanceof JObject set)) {
            return UNUSABLE;
        }
        // Member names are case-sensitive: a set that names its keys only under KEYS has no keys.
        if (!set.has("keys")) {
            return new JwkSet(Map.of(), true);
        }
        if (!(set.get("keys") instanceof JArray list)) {
            return UNUSABLE;
        }
        Map<String, Key> keys = new HashMap<>();
        for (JsonValue v : list.items()) {
            if (!(v instanceof JObject jwk) || !(jwk.get("kid") instanceof JString kid)
                    || !KID.matcher(kid.value()).matches()) {
                return UNUSABLE;
            }
            Key key = key(jwk);
            if (key == null || keys.put(kid.value(), key) != null) {
                return UNUSABLE;
            }
        }
        return new JwkSet(Map.copyOf(keys), true);
    }

    /** Returns the key, or null if it cannot be used. */
    private static Key key(JObject jwk) {
        if (jwk.has("d")) {
            // A private key, whatever the value of d (RFC 8037 section 2).
            return null;
        }
        if (jwk.has("use") && !(jwk.get("use") instanceof JString use && "sig".equals(use.value()))) {
            return null;
        }
        if (jwk.has("key_ops")) {
            if (!(jwk.get("key_ops") instanceof JArray ops)) {
                return null;
            }
            boolean verify = false;
            for (JsonValue op : ops.items()) {
                if (!(op instanceof JString s)) {
                    return null;
                }
                verify |= "verify".equals(s.value());
            }
            if (!verify) {
                return null;
            }
        }
        String kty = jwk.get("kty") instanceof JString s ? s.value() : null;
        String crv = jwk.get("crv") instanceof JString s ? s.value() : null;
        String alg = null;
        if (jwk.has("alg")) {
            if (!(jwk.get("alg") instanceof JString s)) {
                return null;
            }
            alg = s.value();
        }
        if ("OKP".equals(kty) && "Ed25519".equals(crv)) {
            if (alg != null && !"EdDSA".equals(alg) && !"Ed25519".equals(alg)) {
                return null;
            }
            byte[] x = coordinate(jwk.get("x"));
            // A small-order or non-canonical key is not a key; one off the curve only verifies nothing.
            if (x == null || Ed25519.isSmallOrder(x) || Ed25519.isNonCanonical(x)) {
                return null;
            }
            return new Key(Type.ED25519, x, null, Ed25519.isOnCurve(x));
        }
        if ("EC".equals(kty) && "P-256".equals(crv)) {
            if (alg != null && !"ES256".equals(alg)) {
                return null;
            }
            byte[] x = coordinate(jwk.get("x"));
            byte[] y = coordinate(jwk.get("y"));
            if (x == null || y == null) {
                return null;
            }
            return new Key(Type.P256, x, y, P256.isOnCurve(x, y));
        }
        // Another key type or curve (RSA, X25519, ...) cannot be used.
        return null;
    }

    private static byte[] coordinate(JsonValue v) {
        if (!(v instanceof JString s)) {
            return null;
        }
        byte[] bytes = Base64Url.decode(s.value());
        return bytes != null && bytes.length == 32 ? bytes : null;
    }
}
