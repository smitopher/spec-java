// SPDX-License-Identifier: Apache-2.0

package io.github.smitopher.homemandate.signature;

import java.util.Base64;

/**
 * base64url in its one spelling (SPEC-v0 section 7.1): no padding, no other character, and the unused bits of the
 * last character zero (RFC 4648 sections 3.5 and 5).
 *
 * @author Christopher Smith - Initial contribution
 */
final class Base64Url {

    private Base64Url() {
    }

    /** Returns the decoded bytes, or null if the text is not base64url in its one spelling. */
    static byte[] decode(String text) {
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            boolean ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'
                    || c == '_';
            if (!ok) {
                return null;
            }
        }
        if (text.length() % 4 == 1) {
            return null;
        }
        byte[] bytes = Base64.getUrlDecoder().decode(text);
        // Re-encoding gives back the text only if the unused bits were zero.
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes).equals(text) ? bytes : null;
    }

    static String encode(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
