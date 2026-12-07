// SPDX-License-Identifier: Apache-2.0

package io.github.smitopher.homemandate;

import java.util.regex.Pattern;

/**
 * The canonical text form of a trusted proxy (SPEC-v0 section 9.1, {@code config.value} of {@code trusted_proxy}):
 * an IP address or a prefix in CIDR notation. IPv4 in dotted decimal without leading zeros; IPv6 as RFC 5952 section
 * 4 writes it, except that an IPv4-mapped address ({@code ::ffff:0:0/96}) ends in dotted decimal as section 5 writes
 * it; a prefix without host bits; a prefix of full length written as the address alone.
 *
 * @author Christopher Smith - Initial contribution
 */
final class IpPrefix {

    private static final Pattern PREFIX_LENGTH = Pattern.compile("0|[1-9][0-9]{0,2}");
    private static final Pattern IPV4_PART = Pattern.compile("0|[1-9][0-9]{0,2}");

    private IpPrefix() {
    }

    static boolean isCanonical(String text) {
        String address = text;
        int length = -1;
        int slash = text.indexOf('/');
        if (slash >= 0) {
            address = text.substring(0, slash);
            String len = text.substring(slash + 1);
            if (!PREFIX_LENGTH.matcher(len).matches()) {
                return false;
            }
            length = Integer.parseInt(len);
        }
        byte[] bytes = address.indexOf(':') >= 0 ? ipv6(address) : ipv4(address);
        if (bytes == null) {
            return false;
        }
        int bits = bytes.length * 8;
        if (length >= 0 && (length >= bits || hasHostBits(bytes, length))) {
            return false;
        }
        String canonical = bytes.length == 4 ? formatIpv4(bytes, 0) : formatIpv6(bytes);
        return canonical.equals(address);
    }

    private static boolean hasHostBits(byte[] bytes, int length) {
        for (int bit = length; bit < bytes.length * 8; bit++) {
            if ((bytes[bit / 8] & (0x80 >> (bit % 8))) != 0) {
                return true;
            }
        }
        return false;
    }

    private static byte[] ipv4(String text) {
        String[] parts = text.split("\\.", -1);
        if (parts.length != 4) {
            return null;
        }
        byte[] b = new byte[4];
        for (int i = 0; i < 4; i++) {
            if (!IPV4_PART.matcher(parts[i]).matches()) {
                return null;
            }
            int v = Integer.parseInt(parts[i]);
            if (v > 255) {
                return null;
            }
            b[i] = (byte) v;
        }
        return b;
    }

    /** Parses any RFC 4291 text form; the caller compares it with the canonical form. */
    private static byte[] ipv6(String text) {
        byte[] tail = null;
        String s = text;
        int lastColon = s.lastIndexOf(':');
        if (s.indexOf('.') >= 0) {
            tail = ipv4(s.substring(lastColon + 1));
            if (tail == null) {
                return null;
            }
            s = s.substring(0, lastColon + 1) + "0:0";
        }
        int doubleColon = s.indexOf("::");
        if (doubleColon >= 0 && s.indexOf("::", doubleColon + 1) >= 0) {
            return null;
        }
        String[] head;
        String[] rest;
        if (doubleColon >= 0) {
            String h = s.substring(0, doubleColon);
            String r = s.substring(doubleColon + 2);
            head = h.isEmpty() ? new String[0] : h.split(":", -1);
            rest = r.isEmpty() ? new String[0] : r.split(":", -1);
            if (head.length + rest.length > 7) {
                return null;
            }
        } else {
            head = s.split(":", -1);
            rest = new String[0];
            if (head.length != 8) {
                return null;
            }
        }
        int[] groups = new int[8];
        for (int i = 0; i < head.length; i++) {
            if ((groups[i] = group(head[i])) < 0) {
                return null;
            }
        }
        for (int i = 0; i < rest.length; i++) {
            if ((groups[8 - rest.length + i] = group(rest[i])) < 0) {
                return null;
            }
        }
        byte[] b = new byte[16];
        for (int i = 0; i < 8; i++) {
            b[2 * i] = (byte) (groups[i] >> 8);
            b[2 * i + 1] = (byte) groups[i];
        }
        if (tail != null) {
            System.arraycopy(tail, 0, b, 12, 4);
        }
        return b;
    }

    private static int group(String g) {
        if (g.isEmpty() || g.length() > 4) {
            return -1;
        }
        for (int i = 0; i < g.length(); i++) {
            if (Character.digit(g.charAt(i), 16) < 0) {
                return -1;
            }
        }
        return Integer.parseInt(g, 16);
    }

    private static String formatIpv4(byte[] b, int offset) {
        return (b[offset] & 0xFF) + "." + (b[offset + 1] & 0xFF) + "." + (b[offset + 2] & 0xFF) + "."
                + (b[offset + 3] & 0xFF);
    }

    private static String formatIpv6(byte[] b) {
        boolean mapped = true;
        for (int i = 0; i < 10; i++) {
            mapped &= b[i] == 0;
        }
        mapped &= (b[10] & 0xFF) == 0xFF && (b[11] & 0xFF) == 0xFF;
        if (mapped) {
            return "::ffff:" + formatIpv4(b, 12);
        }
        int[] g = new int[8];
        for (int i = 0; i < 8; i++) {
            g[i] = ((b[2 * i] & 0xFF) << 8) | (b[2 * i + 1] & 0xFF);
        }
        // The longest run of two or more zero groups, the first if two are equally long (RFC 5952 section 4.2).
        int bestStart = -1;
        int bestLength = 1;
        for (int i = 0; i < 8;) {
            if (g[i] != 0) {
                i++;
                continue;
            }
            int j = i;
            while (j < 8 && g[j] == 0) {
                j++;
            }
            if (j - i > bestLength) {
                bestStart = i;
                bestLength = j - i;
            }
            i = j;
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 8; i++) {
            if (i == bestStart) {
                sb.append("::");
                i += bestLength - 1;
                continue;
            }
            if (sb.length() > 0 && sb.charAt(sb.length() - 1) != ':') {
                sb.append(':');
            }
            sb.append(Integer.toHexString(g[i]));
        }
        return sb.toString();
    }
}
