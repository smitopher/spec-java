// SPDX-License-Identifier: Apache-2.0

package io.github.smitopher.homemandate.signature;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 * ECDSA verification on P-256 with SHA-256 ({@code ES256}, RFC 7518 section 3.4; the verification of FIPS 186-5
 * section 6.4.2) with the choices SPEC-v0 section 7.1 makes: the signature is {@code r || s} in exactly 64 octets,
 * {@code s} is the lower of its two values ({@code s <= n/2}), and a key that is not a point of the curve verifies
 * nothing. Written with {@code BigInteger} arithmetic instead of the JDK provider, so that each of these choices is in
 * this code and not in a provider that may accept more. Not constant time: it handles public data only.
 *
 * @author Christopher Smith - Initial contribution
 */
final class P256 {

    /** The field prime, the coefficient b and the group order of P-256 (SEC 2 section 2.4.2, FIPS 186-5). */
    private static final BigInteger P = hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
    private static final BigInteger A = P.subtract(BigInteger.valueOf(3));
    private static final BigInteger B = hex("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b");
    private static final BigInteger N = hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    private static final BigInteger HALF_N = N.shiftRight(1);
    private static final Point G = new Point(hex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
            hex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"));

    /** An affine point; {@code null} stands for the point at infinity. */
    private record Point(BigInteger x, BigInteger y) {
    }

    private P256() {
    }

    /**
     * Whether {@code x} and {@code y} (32 octets each, big-endian) name a point of the curve. Coordinates of p or more
     * are not field elements, so they name no point.
     */
    static boolean isOnCurve(byte[] x, byte[] y) {
        return point(x, y) != null;
    }

    static boolean verify(byte[] x, byte[] y, byte[] message, byte[] signature) {
        Point q = point(x, y);
        if (q == null || signature.length != 64) {
            return false;
        }
        BigInteger r = new BigInteger(1, Arrays.copyOfRange(signature, 0, 32));
        BigInteger s = new BigInteger(1, Arrays.copyOfRange(signature, 32, 64));
        if (r.signum() == 0 || r.compareTo(N) >= 0 || s.signum() == 0 || s.compareTo(HALF_N) > 0) {
            return false;
        }
        // The hash has as many bits as n, so it is taken whole.
        BigInteger e = new BigInteger(1, sha256(message));
        BigInteger w = s.modInverse(N);
        Point point = add(multiply(G, e.multiply(w).mod(N)), multiply(q, r.multiply(w).mod(N)));
        return point != null && point.x().mod(N).equals(r);
    }

    private static Point point(byte[] xBytes, byte[] yBytes) {
        if (xBytes.length != 32 || yBytes.length != 32) {
            return null;
        }
        BigInteger x = new BigInteger(1, xBytes);
        BigInteger y = new BigInteger(1, yBytes);
        if (x.compareTo(P) >= 0 || y.compareTo(P) >= 0) {
            return null;
        }
        BigInteger left = y.multiply(y).mod(P);
        BigInteger right = x.pow(3).add(A.multiply(x)).add(B).mod(P);
        return left.equals(right) ? new Point(x, y) : null;
    }

    private static Point add(Point p, Point q) {
        if (p == null) {
            return q;
        }
        if (q == null) {
            return p;
        }
        BigInteger lambda;
        if (p.x().equals(q.x())) {
            if (!p.y().equals(q.y()) || p.y().signum() == 0) {
                return null;
            }
            lambda = p.x().pow(2).multiply(BigInteger.valueOf(3)).add(A).multiply(p.y().shiftLeft(1).modInverse(P))
                    .mod(P);
        } else {
            lambda = q.y().subtract(p.y()).multiply(q.x().subtract(p.x()).modInverse(P)).mod(P);
        }
        BigInteger x = lambda.pow(2).subtract(p.x()).subtract(q.x()).mod(P);
        BigInteger y = lambda.multiply(p.x().subtract(x)).subtract(p.y()).mod(P);
        return new Point(x, y);
    }

    private static Point multiply(Point p, BigInteger k) {
        Point result = null;
        for (int i = k.bitLength() - 1; i >= 0; i--) {
            result = add(result, result);
            if (k.testBit(i)) {
                result = add(result, p);
            }
        }
        return result;
    }

    private static byte[] sha256(byte[] message) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(message);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("every JDK has SHA-256", e);
        }
    }

    private static BigInteger hex(String s) {
        return new BigInteger(s, 16);
    }
}
