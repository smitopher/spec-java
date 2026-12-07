// SPDX-License-Identifier: Apache-2.0

package io.github.smitopher.homemandate;

/**
 * Punycode (RFC 3492) without IDNA: the bootstring algorithm with the parameters of section 5, on lower-case input as
 * a public origin writes it.
 *
 * @author Christopher Smith - Initial contribution
 */
final class Punycode {

    private static final int BASE = 36;
    private static final int TMIN = 1;
    private static final int TMAX = 26;
    private static final int SKEW = 38;
    private static final int DAMP = 700;
    private static final int INITIAL_BIAS = 72;
    private static final int INITIAL_N = 128;

    private Punycode() {
    }

    /** Returns the decoded code points, or null if the input is not valid Punycode. */
    static String decode(String input) {
        StringBuilder output = new StringBuilder();
        int delimiter = input.lastIndexOf('-');
        java.util.List<Integer> out = new java.util.ArrayList<>();
        if (delimiter > 0) {
            for (int j = 0; j < delimiter; j++) {
                char c = input.charAt(j);
                if (c >= 0x80) {
                    return null;
                }
                out.add((int) c);
            }
        }
        int n = INITIAL_N;
        long i = 0;
        int bias = INITIAL_BIAS;
        int in = delimiter > 0 ? delimiter + 1 : 0;
        while (in < input.length()) {
            long oldi = i;
            long w = 1;
            for (int k = BASE;; k += BASE) {
                if (in >= input.length()) {
                    return null;
                }
                int digit = digit(input.charAt(in++));
                if (digit < 0) {
                    return null;
                }
                i += digit * w;
                if (i > Integer.MAX_VALUE) {
                    return null;
                }
                int t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
                if (digit < t) {
                    break;
                }
                w *= BASE - t;
                if (w > Integer.MAX_VALUE) {
                    return null;
                }
            }
            bias = adapt(i - oldi, out.size() + 1, oldi == 0);
            long next = n + i / (out.size() + 1);
            if (next > 0x10FFFF) {
                return null;
            }
            n = (int) next;
            i %= out.size() + 1;
            if (n >= 0xD800 && n <= 0xDFFF) {
                return null;
            }
            out.add((int) i, n);
            i++;
        }
        out.forEach(output::appendCodePoint);
        return output.toString();
    }

    /** Encodes the code points; returns null on overflow. */
    static String encode(String input) {
        int[] cps = input.codePoints().toArray();
        StringBuilder output = new StringBuilder();
        for (int c : cps) {
            if (c < 0x80) {
                output.append((char) c);
            }
        }
        int b = output.length();
        int h = b;
        if (b > 0) {
            output.append('-');
        }
        int n = INITIAL_N;
        long delta = 0;
        int bias = INITIAL_BIAS;
        while (h < cps.length) {
            int m = Integer.MAX_VALUE;
            for (int c : cps) {
                if (c >= n && c < m) {
                    m = c;
                }
            }
            delta += (long) (m - n) * (h + 1);
            if (delta > Integer.MAX_VALUE) {
                return null;
            }
            n = m;
            for (int c : cps) {
                if (c < n) {
                    delta++;
                }
                if (c == n) {
                    long q = delta;
                    for (int k = BASE;; k += BASE) {
                        int t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
                        if (q < t) {
                            break;
                        }
                        output.append(symbol((int) (t + (q - t) % (BASE - t))));
                        q = (q - t) / (BASE - t);
                    }
                    output.append(symbol((int) q));
                    bias = adapt(delta, h + 1, h == b);
                    delta = 0;
                    h++;
                }
            }
            delta++;
            n++;
        }
        return output.toString();
    }

    private static int adapt(long delta, int numPoints, boolean first) {
        delta = first ? delta / DAMP : delta / 2;
        delta += delta / numPoints;
        int k = 0;
        while (delta > ((BASE - TMIN) * TMAX) / 2) {
            delta /= BASE - TMIN;
            k += BASE;
        }
        return (int) (k + (BASE - TMIN + 1) * delta / (delta + SKEW));
    }

    /** Lower-case letters and digits only: a public origin is written in lower case. */
    private static int digit(char c) {
        if (c >= 'a' && c <= 'z') {
            return c - 'a';
        }
        if (c >= '0' && c <= '9') {
            return c - '0' + 26;
        }
        return -1;
    }

    private static char symbol(int d) {
        return (char) (d < 26 ? 'a' + d : '0' + d - 26);
    }
}
