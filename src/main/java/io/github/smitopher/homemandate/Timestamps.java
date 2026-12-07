/*
 * Copyright 2026 Christopher Smith
 * SPDX-License-Identifier: Apache-2.0
 */
package io.github.smitopher.homemandate;

import java.time.DateTimeException;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Points in time and calendar dates as SPEC-v0 section 3.1 item 0 permits them.
 *
 * @author Christopher Smith - Initial contribution
 */
public final class Timestamps {

    /** A point in time with the local date and time it was written in, which applies when no time zone is given. */
    public record Timestamp(Instant instant, LocalDateTime written) {
    }

    // Upper-case T and Z only, at most 9 fractional digits, seconds 00 to 59 (no leap second).
    private static final Pattern DATE_TIME = Pattern.compile(
            "([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-5][0-9])(?:[.]([0-9]{1,9}))?(Z|([+-])([0-9]{2}):([0-9]{2}))");
    private static final Pattern DATE = Pattern.compile("([0-9]{4})-([0-9]{2})-([0-9]{2})");

    private Timestamps() {
    }

    /** Returns the point in time, or null if the text is not a permitted RFC 3339 date-time. */
    public static Timestamp parse(String text) {
        Matcher m = DATE_TIME.matcher(text);
        if (!m.matches()) {
            return null;
        }
        LocalDate date = date(m.group(1), m.group(2), m.group(3));
        int hour = Integer.parseInt(m.group(4));
        int minute = Integer.parseInt(m.group(5));
        if (date == null || hour > 23 || minute > 59) {
            return null;
        }
        int nanos = 0;
        if (m.group(7) != null) {
            String f = (m.group(7) + "00000000").substring(0, 9);
            nanos = Integer.parseInt(f);
        }
        long offsetSeconds = 0;
        if (!"Z".equals(m.group(8))) {
            int oh = Integer.parseInt(m.group(10));
            int om = Integer.parseInt(m.group(11));
            if (oh > 23 || om > 59) {
                return null;
            }
            boolean negative = "-".equals(m.group(9));
            if (negative && oh == 0 && om == 0) {
                // -00:00 means "offset unknown" in RFC 3339; not permitted.
                return null;
            }
            offsetSeconds = (negative ? -1L : 1L) * (oh * 3600L + om * 60L);
        }
        LocalDateTime written = LocalDateTime.of(date.getYear(), date.getMonth(), date.getDayOfMonth(), hour, minute,
                Integer.parseInt(m.group(6)), nanos);
        // Offsets up to ±23:59 exceed java.time.ZoneOffset, so the instant is computed by hand.
        long epochSecond = written.toEpochSecond(ZoneOffset.UTC) - offsetSeconds;
        return new Timestamp(Instant.ofEpochSecond(epochSecond, nanos), written);
    }

    /** Returns the date, or null if the text is not an RFC 3339 full-date of an existing day after the year 0000. */
    public static LocalDate parseDate(String text) {
        Matcher m = DATE.matcher(text);
        return m.matches() ? date(m.group(1), m.group(2), m.group(3)) : null;
    }

    private static LocalDate date(String y, String mo, String d) {
        int year = Integer.parseInt(y);
        if (year == 0) {
            return null;
        }
        try {
            return LocalDate.of(year, Integer.parseInt(mo), Integer.parseInt(d));
        } catch (DateTimeException e) {
            return null;
        }
    }

    /**
     * Parses a duration of the form {@code PT[nH][nM][nS]} (SPEC-v0 section 3.1 item 7) and returns its value in
     * seconds, or -1 if it does not have that form.
     */
    public static long parseDuration(String text) {
        Matcher m = DURATION.matcher(text);
        if (!m.matches() || text.length() < 4) {
            return -1;
        }
        long s = 0;
        if (m.group(1) != null) {
            s += Long.parseLong(m.group(1)) * 3600;
        }
        if (m.group(2) != null) {
            s += Long.parseLong(m.group(2)) * 60;
        }
        if (m.group(3) != null) {
            s += Long.parseLong(m.group(3));
        }
        return s;
    }

    private static final Pattern DURATION = Pattern.compile("PT(?:([0-9]{1,5})H)?(?:([0-9]{1,5})M)?(?:([0-9]{1,5})S)?");
}
