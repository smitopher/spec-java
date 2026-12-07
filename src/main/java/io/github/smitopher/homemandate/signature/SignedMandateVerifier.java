// SPDX-License-Identifier: Apache-2.0

package io.github.smitopher.homemandate.signature;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import io.github.smitopher.homemandate.Mandate;
import io.github.smitopher.homemandate.MandateParser;
import io.github.smitopher.homemandate.MandateParser.InvalidMandateException;
import io.github.smitopher.homemandate.Vocabulary;
import io.github.smitopher.homemandate.json.JsonWriter;

/**
 * Verifies a signed mandate (SPEC-v0 section 7.1, conditions 1 and 2): a compact JWS whose payload is the canonical
 * form of a valid mandate, signed with a key trusted for the issuer the mandate names, for this verifier's audience.
 * <p>
 * Supports {@code EdDSA} with Ed25519, which section 7.1 requires. {@code ES256} is optional and not supported yet; a
 * signature with it yields {@link Verdict.Unsupported}.
 * <p>
 * Succession (condition 3) and the configuration that lets an issuer issue for a principal and an agent are the
 * caller's: see {@link io.github.smitopher.homemandate.Succession}.
 *
 * @author Christopher Smith - Initial contribution
 */
public final class SignedMandateVerifier {

    /** Greatest size of a signed mandate in compact serialization, checked before it is split (section 7.1). */
    public static final int MAX_BYTES = 524_288;

    public sealed interface Verdict {
        record Valid(Mandate mandate) implements Verdict {
        }

        record Invalid(String reason) implements Verdict {
        }

        /** The signature uses an optional algorithm this verifier does not support. */
        record Unsupported(String algorithm) implements Verdict {
        }
    }

    private final String audience;
    private final MandateParser parser;

    /**
     * @param audience the identifier under which issuers know this verifier; a signed mandate is accepted only for it
     */
    public SignedMandateVerifier(String audience, Vocabulary vocabulary) {
        this.audience = audience;
        this.parser = new MandateParser(vocabulary);
    }

    public SignedMandateVerifier(String audience) {
        this(audience, Vocabulary.V0);
    }

    /**
     * @param jws the signed mandate in compact serialization
     * @param issuer the issuer the key set is trusted for
     * @param keySet the JWK Set trusted for {@code issuer}, as stored or received
     */
    public Verdict verify(String jws, String issuer, byte[] keySet) {
        if (jws.getBytes(StandardCharsets.UTF_8).length > MAX_BYTES) {
            return new Verdict.Invalid("larger than 512 KiB");
        }
        String[] segments = jws.split("\\.", -1);
        if (segments.length != 3) {
            return new Verdict.Invalid("not three segments");
        }
        byte[] payload = Base64Url.decode(segments[1]);
        byte[] signature = Base64Url.decode(segments[2]);
        if (payload == null || signature == null) {
            return new Verdict.Invalid("a segment is not base64url in its one spelling");
        }
        JwsHeader header = JwsHeader.parse(segments[0]);
        if (header == null) {
            return new Verdict.Invalid("protected header breaks section 7.1");
        }
        if ("ES256".equals(header.alg())) {
            return new Verdict.Unsupported("ES256");
        }
        if (!"EdDSA".equals(header.alg())) {
            return new Verdict.Invalid("algorithm " + header.alg());
        }

        JwkSet keys = JwkSet.parse(keySet);
        if (!keys.usable()) {
            return new Verdict.Invalid("the key set cannot be used");
        }
        JwkSet.Key key = keys.key(header.kid());
        if (key == null) {
            return new Verdict.Invalid("unknown kid");
        }
        if (key.type() != JwkSet.Type.ED25519) {
            return new Verdict.Invalid("alg does not match the type of the key");
        }
        byte[] signingInput = (segments[0] + "." + segments[1]).getBytes(StandardCharsets.US_ASCII);
        if (!Ed25519.verify(key.x(), signingInput, signature)) {
            return new Verdict.Invalid("signature does not verify");
        }

        Mandate mandate;
        try {
            mandate = parser.parse(payload);
        } catch (InvalidMandateException e) {
            return new Verdict.Invalid("payload is not a valid mandate: " + e.getMessage());
        }
        // One mandate has exactly one payload: its canonical form, byte for byte.
        byte[] canonical = JsonWriter.canonical(mandate.document()).getBytes(StandardCharsets.UTF_8);
        if (!Arrays.equals(canonical, payload)) {
            return new Verdict.Invalid("payload is not canonical");
        }
        if (!issuer.equals(mandate.issuer())) {
            return new Verdict.Invalid("the keys are not trusted for the issuer the mandate names");
        }
        if (!audience.equals(mandate.audience())) {
            return new Verdict.Invalid("audience is not this verifier");
        }
        if (mandate.expires() == null) {
            return new Verdict.Invalid("a signed mandate expires");
        }
        return new Verdict.Valid(mandate);
    }
}
