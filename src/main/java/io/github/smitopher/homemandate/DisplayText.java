/*
 * Copyright 2026 Christopher Smith
 * SPDX-License-Identifier: Apache-2.0
 */
package io.github.smitopher.homemandate;

import java.util.ArrayList;
import java.util.List;

import io.github.smitopher.homemandate.json.JsonValue;

/**
 * The rule for displayed text (SPEC-v0 section 3.1 item 8). It uses the normative code point lists of
 * {@code data/forbidden-codepoints-v0.json}, never the character tables of the Java runtime, so that validity does not
 * change with the Unicode version of the JDK.
 *
 * @author Christopher Smith - Initial contribution
 */
final class DisplayText {

    private static final int ZWNJ = 0x200C;
    private static final int ZWJ = 0x200D;

    private static final int[][] FORBIDDEN;
    private static final int[][] NOT_FIRST;

    static {
        JsonValue.JObject data = Resources.json("forbidden-codepoints-v0.json");
        FORBIDDEN = ranges(data.get("forbidden"));
        NOT_FIRST = ranges(data.get("not_first"));
    }

    private DisplayText() {
    }

    static boolean isValid(String s) {
        if (s.isEmpty() || s.charAt(0) == ' ' || s.charAt(s.length() - 1) == ' ') {
            return false;
        }
        int[] cps = s.codePoints().toArray();
        if (in(NOT_FIRST, cps[0])) {
            return false;
        }
        for (int i = 0; i < cps.length; i++) {
            int cp = cps[i];
            if (in(FORBIDDEN, cp)) {
                return false;
            }
            if (cp == ZWNJ || cp == ZWJ) {
                boolean between = i > 0 && i < cps.length - 1 && !isJoiner(cps[i - 1]) && !isJoiner(cps[i + 1]);
                if (!between) {
                    return false;
                }
            }
        }
        return true;
    }

    private static boolean isJoiner(int cp) {
        return cp == ZWNJ || cp == ZWJ;
    }

    private static boolean in(int[][] ranges, int cp) {
        int lo = 0;
        int hi = ranges.length - 1;
        while (lo <= hi) {
            int mid = (lo + hi) >>> 1;
            if (cp < ranges[mid][0]) {
                hi = mid - 1;
            } else if (cp > ranges[mid][1]) {
                lo = mid + 1;
            } else {
                return true;
            }
        }
        return false;
    }

    private static int[][] ranges(JsonValue v) {
        List<int[]> out = new ArrayList<>();
        for (JsonValue r : ((JsonValue.JArray) v).items()) {
            List<JsonValue> pair = ((JsonValue.JArray) r).items();
            out.add(new int[] { ((JsonValue.JNumber) pair.get(0)).value().intValueExact(),
                    ((JsonValue.JNumber) pair.get(1)).value().intValueExact() });
        }
        out.sort((a, b) -> Integer.compare(a[0], b[0]));
        return out.toArray(int[][]::new);
    }
}
