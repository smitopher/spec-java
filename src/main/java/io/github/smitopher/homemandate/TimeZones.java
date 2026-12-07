/*
 * Copyright 2026 Christopher Smith
 * SPDX-License-Identifier: Apache-2.0
 */
package io.github.smitopher.homemandate;

import java.time.ZoneId;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Household time zones as SPEC-v0 section 4.2 permits them.
 *
 * @author Christopher Smith - Initial contribution
 */
public final class TimeZones {

    // UTC, or Area/Location[/...] where each part begins with an upper-case letter.
    private static final Pattern NAME = Pattern.compile("UTC|[A-Z][A-Za-z0-9_+-]*(/[A-Z][A-Za-z0-9_+-]*)+");
    private static final Set<String> KNOWN = ZoneId.getAvailableZoneIds();

    private TimeZones() {
    }

    /**
     * Returns the zone, or null if the name has another form or the runtime's time zone database does not know it.
     * The lookup is by exact spelling: {@code Europe/BERLIN} is not a name of the database.
     */
    public static ZoneId zone(String name) {
        if (name.length() > 64 || !NAME.matcher(name).matches() || !KNOWN.contains(name)) {
            return null;
        }
        return ZoneId.of(name);
    }
}
