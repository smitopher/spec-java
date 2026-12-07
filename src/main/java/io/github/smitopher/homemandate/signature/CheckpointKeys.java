// SPDX-License-Identifier: Apache-2.0

package io.github.smitopher.homemandate.signature;

import java.nio.charset.StandardCharsets;

/**
 * The public keys that may sign the checkpoints of an audit log (SPEC-v0 section 9.5), and the verification of one
 * checkpoint signature: a JWS in compact serialization with detached payload ({@code header..signature}) under the
 * header and algorithm rules of section 7.1.
 * <p>
 * Whether a checkpoint can be checked is decided by the key its {@code kid} names, never by its {@code alg}, which
 * whoever writes the log chooses (section 9.4): the header must name the algorithm of that key, {@code EdDSA} for an
 * Ed25519 key and {@code ES256} for a P-256 key.
 *
 * @author Christopher Smith - Initial contribution
 */
public final class CheckpointKeys {

    private final JwkSet keys;

    private CheckpointKeys(JwkSet keys) {
        this.keys = keys;
    }

    /** Returns the keys, or null if the key set cannot be used (section 7.1). */
    public static CheckpointKeys parse(byte[] keySet) {
        JwkSet keys = JwkSet.parse(keySet);
        return keys.usable() ? new CheckpointKeys(keys) : null;
    }

    /**
     * @param jws the {@code checkpoint.signature} of the entry
     * @param payload the canonical form of the checkpoint payload the verifier built from the entry
     * @return whether the signature verifies with the key its {@code kid} names
     */
    public boolean verify(String jws, byte[] payload) {
        String[] segments = jws.split("\\.", -1);
        if (segments.length != 3 || !segments[1].isEmpty()) {
            return false;
        }
        JwsHeader header = JwsHeader.parse(segments[0]);
        byte[] signature = Base64Url.decode(segments[2]);
        if (header == null || signature == null) {
            return false;
        }
        JwkSet.Key key = keys.key(header.kid());
        if (key == null) {
            return false;
        }
        // The key the kid names decides the algorithm, and the header must name the same (section 9.4).
        if (!(key.type() == JwkSet.Type.ED25519 ? "EdDSA" : "ES256").equals(header.alg())) {
            return false;
        }
        byte[] signingInput = (segments[0] + "." + Base64Url.encode(payload)).getBytes(StandardCharsets.US_ASCII);
        return key.verify(signingInput, signature);
    }
}
