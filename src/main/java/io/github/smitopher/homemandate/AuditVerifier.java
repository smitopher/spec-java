// SPDX-License-Identifier: Apache-2.0

package io.github.smitopher.homemandate;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import io.github.smitopher.homemandate.json.JsonException;
import io.github.smitopher.homemandate.json.JsonParser;
import io.github.smitopher.homemandate.json.JsonValue;
import io.github.smitopher.homemandate.json.JsonValue.JArray;
import io.github.smitopher.homemandate.json.JsonValue.JNumber;
import io.github.smitopher.homemandate.json.JsonValue.JObject;
import io.github.smitopher.homemandate.json.JsonValue.JString;
import io.github.smitopher.homemandate.json.JsonWriter;
import io.github.smitopher.homemandate.signature.CheckpointKeys;

/**
 * Verifies an audit log (SPEC-v0 sections 9.4 and 9.5): the conditions of validity, {@code broken_at}, the findings
 * {@code integrity_broken_at}, {@code conformance_broken_at} and {@code unknown_version_at}, and, for a valid log,
 * how far its checkpoints anchor it and where the writer first missed the cadence of checkpoints.
 *
 * @author Christopher Smith - Initial contribution
 */
public final class AuditVerifier {

    /** Greatest size of an entry in bytes (section 9.4). */
    public static final int MAX_ENTRY_BYTES = 65_536;

    private static final Pattern TYPE = Pattern.compile("https://home-mandate\\.org/audit/v(0|[1-9][0-9]{0,8})");
    private static final String CHECKPOINT_TYPE = "https://home-mandate.org/audit-checkpoint/v0";
    private static final Pattern DIGEST = Pattern.compile("sha256:[0-9a-f]{64}");
    private static final Duration CADENCE_TIME = Duration.ofHours(24);
    private static final int CADENCE_ENTRIES = 1000;
    /** The audit versions whose entries may keep noncharacters, from the correction of that name (section 14). */
    private static final Set<Integer> NONCHARACTERS_TOLERATED = correctedVersions("noncharacters");

    /** The position a relying party saw covered by the last checkpoint it verified (section 9.5). */
    public record LastSeen(long seq, String digest) {
        public LastSeen {
            if (seq < 1 || !DIGEST.matcher(digest).matches()) {
                throw new IllegalArgumentException("last_seen needs a seq of at least 1 and a digest of section 9.4");
            }
        }
    }

    /** The result of a verification; the {@code Long} members are null where the section reports nothing. */
    public sealed interface Outcome {
    }

    /**
     * @param anchored for a valid log verified with keys, the {@code seq} up to which a verified checkpoint covers it
     * @param checkpointGapAt for a valid log with a checkpoint, the first entry after which the cadence was missed
     */
    public record Report(boolean valid, int entries, Long brokenAt, Long anchored, Long integrityBrokenAt,
            Long conformanceBrokenAt, Long unknownVersionAt, Long checkpointGapAt) implements Outcome {
    }

    /** A checkpoint's {@code kid} names a key of an algorithm this verifier does not implement (ES256). */
    public record Unsupported() implements Outcome {
    }

    private final CheckpointKeys keys;
    private final String logId;
    private final LastSeen lastSeen;
    private final AuditEntryRules rules;

    /**
     * @param keys the public keys of the log, or null to verify without keys
     * @param logId the expected {@code log_id}, or null; only with keys
     * @param lastSeen the position a relying party saw, or null; only with keys
     */
    public AuditVerifier(CheckpointKeys keys, String logId, LastSeen lastSeen, Vocabulary vocabulary) {
        this.keys = keys;
        this.logId = logId;
        this.lastSeen = lastSeen;
        this.rules = new AuditEntryRules(vocabulary);
    }

    public AuditVerifier() {
        this(null, null, null, Vocabulary.V0);
    }

    /**
     * Splits the exchange format into entries: at U+000A only, without the line feed and a carriage return before
     * it. A final line feed is optional.
     */
    public static List<byte[]> splitLines(byte[] jsonl) {
        List<byte[]> lines = new ArrayList<>();
        int start = 0;
        for (int i = 0; i < jsonl.length; i++) {
            if (jsonl[i] == '\n') {
                int end = i > start && jsonl[i - 1] == '\r' ? i - 1 : i;
                lines.add(java.util.Arrays.copyOfRange(jsonl, start, end));
                start = i + 1;
            }
        }
        if (start < jsonl.length) {
            lines.add(java.util.Arrays.copyOfRange(jsonl, start, jsonl.length));
        }
        return lines;
    }

    /** Returns the digest of an entry (section 9.4), or null if it has none. */
    public static String entryDigest(byte[] entry) {
        return Entry.read(entry).digest;
    }

    public Outcome verify(List<byte[]> texts) {
        List<Entry> entries = new ArrayList<>();
        for (byte[] t : texts) {
            entries.add(Entry.read(t));
        }
        int n = entries.size();

        // Condition 1, and the findings conformance_broken_at and unknown_version_at.
        int firstCondition1 = -1;
        int firstConformance = -1;
        int firstUnknown = -1;
        int newest = -1;
        for (int i = 0; i < n; i++) {
            Entry e = entries.get(i);
            boolean unknown = e.version != null && !AuditSchemas.knows(e.version);
            boolean conformance;
            if (e.digest == null || e.version == null || e.version < newest) {
                conformance = true;
            } else if (unknown || firstUnknown >= 0) {
                // From an entry of an unknown version on, no content is checked against condition 1.
                conformance = false;
            } else {
                conformance = !keepsCondition1(e);
            }
            if (e.version != null) {
                newest = Math.max(newest, e.version);
            }
            if (unknown && firstUnknown < 0) {
                firstUnknown = i;
            }
            if (conformance && firstConformance < 0) {
                firstConformance = i;
            }
            if ((conformance || unknown) && firstCondition1 < 0) {
                firstCondition1 = i;
            }
        }

        // Conditions 2 and 3 over every entry, and entries that take no part in the chain.
        boolean condition2 = n == 0 || keepsCondition2(entries);
        int firstCondition3 = -1;
        int firstIntegrity = condition2 ? -1 : 0;
        for (int i = 0; i < n; i++) {
            Entry e = entries.get(i);
            if (!e.inChain()) {
                firstIntegrity = firstIntegrity < 0 ? i : firstIntegrity;
                continue;
            }
            if (i > 0) {
                Entry p = entries.get(i - 1);
                boolean linked = p.inChain() && e.seq == p.seq + 1 && e.prev instanceof JString s
                        && s.value().equals(p.digest);
                if (!linked) {
                    firstCondition3 = firstCondition3 < 0 ? i : firstCondition3;
                    firstIntegrity = firstIntegrity < 0 ? i : firstIntegrity;
                }
            }
        }

        // Condition 4: the checkpoints, and the position the relying party saw.
        Condition4 c4 = checkCondition4(entries);
        if (c4 == null) {
            return new Unsupported();
        }
        if (c4.firstViolation >= 0) {
            firstIntegrity = firstIntegrity < 0 ? c4.firstViolation : Math.min(firstIntegrity, c4.firstViolation);
        }

        Long integrity = firstIntegrity < 0 ? null : named(entries.get(firstIntegrity));
        Long conformance = firstConformance < 0 ? null : named(entries.get(firstConformance));
        Long unknown = firstUnknown < 0 ? null : named(entries.get(firstUnknown));
        boolean valid = integrity == null && conformance == null && unknown == null;

        Long brokenAt = null;
        if (firstCondition1 >= 0) {
            brokenAt = named(entries.get(firstCondition1));
        } else if (!condition2) {
            brokenAt = named(entries.get(0));
        } else if (firstCondition3 >= 0) {
            brokenAt = named(entries.get(firstCondition3));
        } else if (c4.firstViolation >= 0) {
            brokenAt = named(entries.get(c4.firstViolation));
        } else if (c4.lastSeenMissing) {
            brokenAt = c4.fallbackSeq;
        }
        if (c4.lastSeenMissing && integrity == null) {
            integrity = c4.fallbackSeq;
            valid = false;
        }

        Long anchored = valid && keys != null ? c4.anchored : null;
        Long gap = valid ? checkpointGap(entries) : null;
        return new Report(valid, n, valid ? null : brokenAt, anchored, integrity, conformance, unknown, gap);
    }

    private static Set<Integer> correctedVersions(String correction) {
        Set<Integer> versions = new java.util.HashSet<>();
        for (JsonValue c : ((JArray) Resources.json("corrections-v0.json").get("corrections")).items()) {
            JObject o = (JObject) c;
            if (correction.equals(((JString) o.get("id")).value())) {
                for (JsonValue f : ((JArray) o.get("formats")).items()) {
                    Matcher m = TYPE.matcher(((JString) f).value());
                    if (m.matches()) {
                        versions.add(Integer.valueOf(m.group(1)));
                    }
                }
            }
        }
        return Set.copyOf(versions);
    }

    private boolean keepsCondition1(Entry e) {
        if (e.noncharacters && !NONCHARACTERS_TOLERATED.contains(e.version)) {
            return false;
        }
        return AuditSchemas.conforms(e.version, e.object) && rules.keeps(e.object);
    }

    /**
     * The first entry has {@code seq} 1 (and {@code prev} null), or a later {@code log.truncated} entry accounts for
     * the deleted beginning, whatever its version and whether or not it keeps the rules.
     */
    private static boolean keepsCondition2(List<Entry> entries) {
        Entry first = entries.get(0);
        if (first.seq == null) {
            return false;
        }
        if (first.seq == 1) {
            // A prev other than null breaks the schema (condition 1), not the chain.
            return true;
        }
        if (!(first.prev instanceof JString prev)) {
            return false;
        }
        for (int i = 1; i < entries.size(); i++) {
            Truncation t = entries.get(i).truncation();
            if (t != null && t.upToSeq == first.seq - 1 && prev.value().equals(t.lastDigest)) {
                return true;
            }
        }
        return false;
    }

    private record Condition4(int firstViolation, Long fallbackSeq, boolean lastSeenMissing, long anchored) {
    }

    private record Truncation(long upToSeq, String lastDigest) {
    }

    /** Returns null if a checkpoint cannot be checked with the keys given. */
    private Condition4 checkCondition4(List<Entry> entries) {
        int first = -1;
        String commonLogId = null;
        long anchored = 0;
        for (int i = 0; i < entries.size(); i++) {
            Entry e = entries.get(i);
            if (!"log.checkpoint".equals(e.event)) {
                continue;
            }
            JObject cp = e.member("checkpoint") instanceof JObject o ? o : null;
            String id = cp != null && cp.get("log_id") instanceof JString s ? s.value() : null;
            String signature = cp != null && cp.get("signature") instanceof JString s ? s.value() : null;
            boolean ok = id != null && signature != null;
            if (ok && commonLogId == null) {
                commonLogId = id;
            }
            ok &= id != null && id.equals(commonLogId);
            if (ok && keys != null) {
                ok = logId == null || logId.equals(id);
                if (ok) {
                    switch (verifyCheckpoint(e, id, signature)) {
                        case VERIFIED -> anchored = e.seq - 1;
                        case FAILED -> ok = false;
                        case UNSUPPORTED -> {
                            return null;
                        }
                    }
                }
            }
            if (!ok && first < 0) {
                first = i;
            }
        }
        if (keys == null || lastSeen == null) {
            return new Condition4(first, null, false, anchored);
        }
        // The log still holds the position, or a log.truncated entry that a verified checkpoint anchors accounts
        // for it; otherwise the first entry that fails to.
        int site = -1;
        for (int i = 0; i < entries.size(); i++) {
            Entry e = entries.get(i);
            Truncation t = e.truncation();
            boolean candidate;
            boolean holds;
            if (t != null && t.upToSeq >= lastSeen.seq()) {
                candidate = true;
                boolean binds = t.upToSeq > lastSeen.seq() || lastSeen.digest().equals(t.lastDigest);
                holds = binds && e.seq != null && e.seq <= anchored;
            } else {
                candidate = e.seq != null && e.seq == lastSeen.seq();
                holds = candidate && lastSeen.digest().equals(e.digest);
            }
            if (holds) {
                return new Condition4(first, null, false, anchored);
            }
            if (candidate && site < 0) {
                site = i;
            }
        }
        if (site >= 0) {
            return new Condition4(first < 0 ? site : Math.min(first, site), null, false, anchored);
        }
        if (first >= 0) {
            return new Condition4(first, null, false, anchored);
        }
        long fallback = 0;
        for (int i = entries.size() - 1; i >= 0; i--) {
            if (entries.get(i).inChain()) {
                fallback = entries.get(i).seq;
                break;
            }
        }
        return new Condition4(-1, fallback, true, anchored);
    }

    private CheckpointKeys.Verdict verifyCheckpoint(Entry e, String id, String signature) {
        if (e.seq == null || !(e.prev instanceof JString prev) || !(e.member("recorded_at") instanceof JString at)) {
            return CheckpointKeys.Verdict.FAILED;
        }
        Map<String, JsonValue> payload = new LinkedHashMap<>();
        payload.put("type", new JString(CHECKPOINT_TYPE));
        payload.put("log_id", new JString(id));
        payload.put("seq", new JNumber(Long.toString(e.seq - 1), java.math.BigDecimal.valueOf(e.seq - 1)));
        payload.put("digest", prev);
        payload.put("at", at);
        byte[] bytes = JsonWriter.canonical(new JObject(payload)).getBytes(StandardCharsets.UTF_8);
        return keys.verify(signature, bytes);
    }

    /** The cadence of checkpoints (section 9.5, "The signer" item 3), counted from the first checkpoint. */
    private static Long checkpointGap(List<Entry> entries) {
        Instant checkpoint = null;
        int count = 0;
        boolean lateStart = false;
        for (Entry e : entries) {
            boolean isCheckpoint = "log.checkpoint".equals(e.event);
            if (checkpoint == null) {
                if (isCheckpoint) {
                    checkpoint = e.recordedAt();
                }
                continue;
            }
            boolean late = e.recordedAt().isAfter(checkpoint.plus(CADENCE_TIME));
            boolean gap;
            if (isCheckpoint) {
                gap = count >= 1 && !lateStart && late;
            } else if (count == 0) {
                gap = false;
                lateStart = late;
            } else {
                gap = lateStart || late || count >= CADENCE_ENTRIES;
            }
            if (gap && e.version != null && e.version >= 1) {
                return e.seq;
            }
            if (isCheckpoint) {
                checkpoint = e.recordedAt();
                count = 0;
                lateStart = false;
            } else {
                count++;
            }
        }
        return null;
    }

    /** The {@code seq} that names an entry in a result, or 0 if it has none that can be read. */
    private static Long named(Entry e) {
        return e.seq == null ? Long.valueOf(0) : e.seq;
    }

    /** One entry as the verifier reads it. */
    private static final class Entry {
        /** The entry read as I-JSON (noncharacters aside); null if it has no digest. */
        JObject object;
        /** The entry read as far as it can be, for the members every version keeps; null if not an object. */
        JObject readable;
        String digest;
        Long seq;
        Integer version;
        String event;
        JsonValue prev;
        boolean noncharacters;

        static Entry read(byte[] bytes) {
            Entry e = new Entry();
            if (bytes.length > MAX_ENTRY_BYTES) {
                return e;
            }
            JsonValue strict = null;
            try {
                strict = JsonParser.strictAllowingNoncharacters(bytes);
                try {
                    JsonParser.strict(bytes);
                } catch (JsonException x) {
                    e.noncharacters = true;
                }
            } catch (JsonException x) {
                // Not I-JSON: no digest, but the seq may still be readable.
            }
            if (strict instanceof JObject o && safeIntegers(o)) {
                e.object = o;
                e.digest = digest(o);
            }
            // An entry that is not I-JSON (not UTF-8, a lone surrogate, too deep) cannot be read at all, so its seq is
            // not
            // readable either; one that is I-JSON but has a number outside the integers of section 9.4 can be.
            e.readable = strict instanceof JObject o ? o : null;
            if (e.readable != null) {
                if (e.readable.get("seq") instanceof JNumber s) {
                    e.seq = s.safeInteger();
                }
                if (e.readable.get("type") instanceof JString t) {
                    Matcher m = TYPE.matcher(t.value());
                    if (m.matches()) {
                        e.version = Integer.valueOf(m.group(1));
                    }
                }
                e.event = e.readable.get("event") instanceof JString ev ? ev.value() : null;
                e.prev = e.readable.get("prev");
            }
            return e;
        }

        boolean inChain() {
            return digest != null && seq != null;
        }

        JsonValue member(String name) {
            return readable == null ? null : readable.get(name);
        }

        Truncation truncation() {
            if (!"log.truncated".equals(event) || !(member("truncated") instanceof JObject t)
                    || !(t.get("up_to_seq") instanceof JNumber up) || up.safeInteger() == null
                    || !(t.get("last_digest") instanceof JString last)) {
                return null;
            }
            return new Truncation(up.safeInteger(), last.value());
        }

        Instant recordedAt() {
            return Timestamps.parse(((JString) object.get("recorded_at")).value()).instant();
        }

        private static boolean safeIntegers(JsonValue v) {
            return switch (v) {
                case JObject o -> o.members().values().stream().allMatch(Entry::safeIntegers);
                case JArray a -> a.items().stream().allMatch(Entry::safeIntegers);
                case JNumber n -> n.safeInteger() != null;
                default -> true;
            };
        }

        private static String digest(JObject o) {
            try {
                byte[] hash = MessageDigest.getInstance("SHA-256")
                        .digest(JsonWriter.canonical(o).getBytes(StandardCharsets.UTF_8));
                return "sha256:" + HexFormat.of().formatHex(hash);
            } catch (NoSuchAlgorithmException x) {
                throw new IllegalStateException(x);
            }
        }
    }
}
