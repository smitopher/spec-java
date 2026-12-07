/*
 * Copyright 2026 Christopher Smith
 * SPDX-License-Identifier: Apache-2.0
 */
package io.github.smitopher.homemandate.signature;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Set;

/**
 * Ed25519 verification (RFC 8032 section 5.1.7) with the exact choices SPEC-v0 section 7.1 makes where libraries
 * differ:
 * <ul>
 * <li>the equation without the cofactor, {@code [S]B = R + [k]A}, with {@code k} = SHA-512(R || A || M) reduced
 * modulo L;</li>
 * <li>{@code S < L};</li>
 * <li>{@code R} and {@code A} canonically encoded (encoded y less than p) and not of small order.</li>
 * </ul>
 * The JDK's EdDSA provider is not used, because the specification fixes these behaviours and a provider can change
 * them. Arithmetic is affine on the twisted Edwards curve with {@link BigInteger}; it is slow but simple to review,
 * and only public values are involved.
 *
 * @author Christopher Smith - Initial contribution
 */
final class Ed25519 {

    private static final BigInteger P = BigInteger.TWO.pow(255).subtract(BigInteger.valueOf(19));
    private static final BigInteger L = BigInteger.TWO.pow(252)
            .add(new BigInteger("27742317777372353535851937790883648493"));
    private static final BigInteger D = BigInteger.valueOf(-121665)
            .multiply(BigInteger.valueOf(121666).modInverse(P)).mod(P);
    private static final BigInteger SQRT_M1 = BigInteger.TWO.modPow(P.subtract(BigInteger.ONE).shiftRight(2), P);

    private record Point(BigInteger x, BigInteger y) {
    }

    private static final Point IDENTITY = new Point(BigInteger.ZERO, BigInteger.ONE);
    private static final Point B = new Point(
            new BigInteger("15112221349535400772501151409588531511454012693041857206046113283949847762202"),
            new BigInteger("46316835694926478169428394003475163141307993866256225615783033603165251855960"));

    /** The encodings of points of small order that section 7.1 lists, including the non-canonical sign bits. */
    private static final Set<String> SMALL_ORDER = Set.of(
            "0100000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000080",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000080",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa");

    private Ed25519() {
    }

    /** Whether the 32 bytes are one of the small-order encodings, which are never keys and never an R. */
    static boolean isSmallOrder(byte[] encoded) {
        return SMALL_ORDER.contains(HexFormat.of().formatHex(encoded));
    }

    /** Whether the encoded y is at least p, the non-canonical form section 7.1 rejects. */
    static boolean isNonCanonical(byte[] encoded) {
        return y(encoded).compareTo(P) >= 0;
    }

    /** Whether the 32 bytes decode to a point of the curve (canonical encoding assumed checked separately). */
    static boolean isOnCurve(byte[] encoded) {
        return decode(encoded) != null;
    }

    /**
     * Verifies a signature. The key must already have passed the checks of the key set (32 bytes, canonical, not of
     * small order); a key that is not a point of the curve verifies nothing.
     */
    static boolean verify(byte[] publicKey, byte[] message, byte[] signature) {
        if (signature.length != 64 || publicKey.length != 32) {
            return false;
        }
        byte[] r = new byte[32];
        byte[] s = new byte[32];
        System.arraycopy(signature, 0, r, 0, 32);
        System.arraycopy(signature, 32, s, 0, 32);
        BigInteger sValue = littleEndian(s);
        if (sValue.compareTo(L) >= 0 || isSmallOrder(r) || isNonCanonical(r) || isSmallOrder(publicKey)
                || isNonCanonical(publicKey)) {
            return false;
        }
        Point rPoint = decode(r);
        Point a = decode(publicKey);
        if (rPoint == null || a == null) {
            return false;
        }
        BigInteger k = littleEndian(sha512(r, publicKey, message)).mod(L);
        Point left = multiply(B, sValue);
        Point right = add(rPoint, multiply(a, k));
        return left.equals(right);
    }

    private static BigInteger y(byte[] encoded) {
        byte[] copy = encoded.clone();
        copy[31] &= 0x7F;
        return littleEndian(copy);
    }

    /** RFC 8032 section 5.1.3, rejecting a y that is not less than p. */
    private static Point decode(byte[] encoded) {
        BigInteger y = y(encoded);
        if (y.compareTo(P) >= 0) {
            return null;
        }
        boolean xSign = (encoded[31] & 0x80) != 0;
        BigInteger y2 = y.multiply(y).mod(P);
        BigInteger u = y2.subtract(BigInteger.ONE).mod(P);
        BigInteger v = D.multiply(y2).add(BigInteger.ONE).mod(P);
        BigInteger v3 = v.modPow(BigInteger.valueOf(3), P);
        BigInteger v7 = v3.multiply(v3).multiply(v).mod(P);
        BigInteger x = u.multiply(v3).multiply(u.multiply(v7).modPow(P.subtract(BigInteger.valueOf(5)).shiftRight(3), P))
                .mod(P);
        BigInteger vx2 = v.multiply(x).multiply(x).mod(P);
        if (vx2.equals(u)) {
            // x is a square root.
        } else if (vx2.equals(u.negate().mod(P))) {
            x = x.multiply(SQRT_M1).mod(P);
        } else {
            return null;
        }
        if (x.signum() == 0 && xSign) {
            return null;
        }
        if (x.testBit(0) != xSign) {
            x = P.subtract(x);
        }
        return new Point(x, y);
    }

    /** The complete addition law of the twisted Edwards curve with a = −1. */
    private static Point add(Point p, Point q) {
        BigInteger x1y2 = p.x().multiply(q.y());
        BigInteger x2y1 = q.x().multiply(p.y());
        BigInteger y1y2 = p.y().multiply(q.y());
        BigInteger x1x2 = p.x().multiply(q.x());
        BigInteger dxy = D.multiply(x1x2).multiply(y1y2).mod(P);
        BigInteger x = x1y2.add(x2y1).multiply(BigInteger.ONE.add(dxy).modInverse(P)).mod(P);
        BigInteger y = y1y2.add(x1x2).multiply(BigInteger.ONE.subtract(dxy).mod(P).modInverse(P)).mod(P);
        return new Point(x, y);
    }

    private static Point multiply(Point p, BigInteger n) {
        Point result = IDENTITY;
        for (int i = n.bitLength() - 1; i >= 0; i--) {
            result = add(result, result);
            if (n.testBit(i)) {
                result = add(result, p);
            }
        }
        return result;
    }

    private static BigInteger littleEndian(byte[] bytes) {
        byte[] be = new byte[bytes.length];
        for (int i = 0; i < bytes.length; i++) {
            be[i] = bytes[bytes.length - 1 - i];
        }
        return new BigInteger(1, be);
    }

    private static byte[] sha512(byte[]... parts) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-512");
            for (byte[] part : parts) {
                md.update(part);
            }
            return md.digest();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-512 is required of every Java runtime", e);
        }
    }
}
