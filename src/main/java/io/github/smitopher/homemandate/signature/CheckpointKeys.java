// SPDX-License-Identifier: Apache-2.0

package io.github.smitopher.homemandate.signature;

import java.nio.charset.StandardCharsets;

/**
 * The public keys that may sign the checkpoints of an audit log (SPEC-v0 section 9.5), and the verification of one
 * checkpoint signature: a JWS in compact serialization with detached payload ({@code header..signature}) under the
 * header and algorithm rules of section 7.1.
 * <p>
 * Whether a checkpoint can be checked is decided by the key its {@code kid} names, never by its {@code alg}, which
 * whoever writes the log chooses (section 9.4): a {@code kid} that names a P-256 key, which this verifier does not
 * use because it does not implement ES256, gives {@link Verdict#UNSUPPORTED}.
 *
 * @author Christopher Smith - Initial contribution
 */
public final class CheckpointKeys {

    public enum Verdict {
        VERIFIED,
        /** The signature does not verify, or the checkpoint cannot be checked with these keys. */
        FAILED,
        /** The {@code kid} names a key of an algorithm this verifier does not implement. */
        UNSUPPORTED
    }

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
     */
    public Verdict verify(String jws, byte[] payload) {
        String[] segments = jws.split("\\.", -1);
        if (segments.length != 3 || !segments[1].isEmpty()) {
            return Verdict.FAILED;
        }
        JwsHeader header = JwsHeader.parse(segments[0]);
        byte[] signature = Base64Url.decode(segments[2]);
        if (header == null || signature == null) {
            return Verdict.FAILED;
        }
        JwkSet.Key key = keys.key(header.kid());
        if (key == null) {
            return Verdict.FAILED;
        }
        if (key.type() == JwkSet.Type.P256) {
            return Verdict.UNSUPPORTED;
        }
        if (!"EdDSA".equals(header.alg()) || !key.onCurve()) {
            return Verdict.FAILED;
        }
        byte[] signingInput = (segments[0] + "." + Base64Url.encode(payload)).getBytes(StandardCharsets.US_ASCII);
        return Ed25519.verify(key.x(), signingInput, signature) ? Verdict.VERIFIED : Verdict.FAILED;
    }
}
