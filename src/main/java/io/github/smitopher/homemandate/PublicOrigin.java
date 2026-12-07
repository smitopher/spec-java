// SPDX-License-Identifier: Apache-2.0

package io.github.smitopher.homemandate;

import java.util.regex.Pattern;

/**
 * The one form of a public origin (SPEC-v0 section 11.7 item 1), as a verifier of an audit log checks it: without
 * IDNA, which two verifiers could apply differently (section 9.4).
 *
 * @author Christopher Smith - Initial contribution
 */
final class PublicOrigin {

    private static final Pattern LABEL = Pattern.compile("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?");
    private static final Pattern HEX_NUMBER = Pattern.compile("0x[0-9a-f]*");
    private static final Pattern PORT = Pattern.compile("[1-9][0-9]{0,4}");

    private PublicOrigin() {
    }

    static boolean isOneForm(String origin) {
        if (!origin.startsWith("https://")) {
            return false;
        }
        String rest = origin.substring("https://".length());
        String host = rest;
        int colon = rest.indexOf(':');
        if (colon >= 0) {
            host = rest.substring(0, colon);
            String port = rest.substring(colon + 1);
            if (!PORT.matcher(port).matches()) {
                return false;
            }
            int p = Integer.parseInt(port);
            if (p > 65535 || p == 443) {
                return false;
            }
        }
        if (host.isEmpty() || host.length() > 253) {
            return false;
        }
        String[] labels = host.split("\\.", -1);
        if (labels.length < 2) {
            return false;
        }
        for (String label : labels) {
            if (!LABEL.matcher(label).matches()) {
                return false;
            }
            if (label.startsWith("xn--") && !isALabel(label)) {
                return false;
            }
        }
        String last = labels[labels.length - 1];
        // So that no URL parser reads the host as an IPv4 address (WHATWG URL, "ends in a number").
        return last.chars().anyMatch(c -> c >= 'a' && c <= 'z') && !HEX_NUMBER.matcher(last).matches();
    }

    /**
     * An {@code xn--} label decodes with Punycode to a label with a character outside ASCII, none of them below
     * U+00A0 (the C1 controls), and encoding that label gives the same {@code xn--} label back.
     */
    private static boolean isALabel(String label) {
        String decoded = Punycode.decode(label.substring(4));
        if (decoded == null || decoded.codePoints().noneMatch(c -> c >= 0x80)
                || decoded.codePoints().anyMatch(c -> c >= 0x80 && c < 0xA0)) {
            return false;
        }
        return label.substring(4).equals(Punycode.encode(decoded));
    }
}
