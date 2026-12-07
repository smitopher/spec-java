// SPDX-License-Identifier: Apache-2.0

package io.github.smitopher.homemandate;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import io.github.smitopher.homemandate.MandateParser.InvalidMandateException;
import io.github.smitopher.homemandate.Result.Reason;
import io.github.smitopher.homemandate.Timestamps.Timestamp;
import io.github.smitopher.homemandate.json.JsonException;
import io.github.smitopher.homemandate.json.JsonParser;
import io.github.smitopher.homemandate.json.JsonValue;
import io.github.smitopher.homemandate.json.JsonValue.JObject;
import io.github.smitopher.homemandate.json.JsonValue.JString;

/**
 * Selection of the mandate among the stored documents (SPEC-v0 section 4.3), followed by its evaluation.
 *
 * @author Christopher Smith - Initial contribution
 */
public final class Selection {

    /** A stored document as the implementation holds it, valid or not, with its status. */
    public record Stored(byte[] document, boolean revoked) {
        public Stored {
            document = document.clone();
        }

        @Override
        public byte[] document() {
            return document.clone();
        }
    }

    /** The agent and principal of a request, as the PEP determines them. */
    public record Subject(String clientId, String principal) {
    }

    /**
     * The result, and the {@code id} of the mandate that was evaluated or of the revoked mandate the result names;
     * {@code selected} is null when there is none.
     */
    public record Outcome(Result result, String selected) {
    }

    /** A stored document, parsed once. {@code mandate} is null for an invalid one. */
    private record Document(Mandate mandate) {
    }

    private final MandateParser parser;
    private final Evaluator evaluator;

    public Selection(Vocabulary vocabulary) {
        this.parser = new MandateParser(vocabulary);
        this.evaluator = new Evaluator(vocabulary);
    }

    public Selection() {
        this(Vocabulary.V0);
    }

    /**
     * Selects and evaluates.
     *
     * @param request the request; its {@code revoked} is ignored, because the status comes from {@code stored}
     * @param requestWellFormed false if the request could not be expressed in the input types (a caller-side
     *            decoding failure); it is then denied with {@code invalid_request} after the selection, as section
     *            10.2 orders it
     */
    public Outcome select(List<Stored> stored, Subject subject, Request request, boolean requestWellFormed) {
        // A subject no mandate could name is denied before any selection (sections 4.3 and 6).
        if (subject.clientId() == null || subject.clientId().isEmpty() || subject.principal() == null
                || !MandateParser.PRINCIPAL.matcher(subject.principal()).matches()) {
            return new Outcome(Result.deny(Reason.INVALID_REQUEST, null), null);
        }

        List<Document> candidates = new ArrayList<>();
        List<Document> revoked = new ArrayList<>();
        for (Stored s : stored) {
            Mandate mandate = parse(s.document());
            boolean concerns = mandate != null
                    ? mandate.clientId().equals(subject.clientId()) && mandate.principal().equals(subject.principal())
                    : invalidDocumentConcerns(s.document(), subject);
            if (concerns) {
                (s.revoked() ? revoked : candidates).add(new Document(mandate));
            }
        }

        // Step 2.
        if (candidates.isEmpty()) {
            if (revoked.isEmpty()) {
                return new Outcome(Result.deny(Reason.NO_MANDATE, null), null);
            }
            Mandate only = revoked.size() == 1 ? revoked.get(0).mandate() : null;
            return only != null ? new Outcome(Result.deny(Reason.REVOKED, only.digest()), only.id())
                    : new Outcome(Result.deny(Reason.REVOKED, null), null);
        }

        // Step 3. A point in time that is not readable selects only a sole candidate (section 10.2).
        Timestamp time = request.time() == null ? null : Timestamps.parse(request.time());
        if (time == null) {
            return candidates.size() == 1 ? evaluate(candidates.get(0), request, requestWellFormed)
                    : new Outcome(Result.deny(Reason.INVALID_REQUEST, null), null);
        }
        Instant t = time.instant();
        List<Document> current = new ArrayList<>();
        for (Document d : candidates) {
            if (d.mandate() == null || validAt(d.mandate(), t)) {
                current.add(d);
            }
        }
        if (current.size() == 1) {
            return evaluate(current.get(0), request, requestWellFormed);
        }
        if (current.size() > 1) {
            return new Outcome(Result.deny(Reason.AMBIGUOUS_MANDATE, null), null);
        }
        return candidates.size() == 1 ? evaluate(candidates.get(0), request, requestWellFormed)
                : new Outcome(Result.deny(Reason.NO_MANDATE, null), null);
    }

    private Outcome evaluate(Document d, Request request, boolean requestWellFormed) {
        Mandate m = d.mandate();
        if (m == null) {
            return new Outcome(Evaluator.invalidMandate(), null);
        }
        if (!requestWellFormed) {
            return new Outcome(Result.deny(Reason.INVALID_REQUEST, m.digest()), m.id());
        }
        Request active = new Request(request.entityId(), request.category(), request.areas(), request.critical(),
                request.action(), request.parameters(), request.time(), request.timezone(), false);
        return new Outcome(evaluator.evaluate(m, active), m.id());
    }

    private static boolean validAt(Mandate m, Instant t) {
        return !t.isBefore(m.validFrom().instant()) && (m.expires() == null || t.isBefore(m.expires().instant()));
    }

    private Mandate parse(byte[] document) {
        try {
            return parser.parse(document);
        } catch (InvalidMandateException e) {
            return null;
        }
    }

    /**
     * Step 1: an invalid document counts for the agent and principal it names, read without further validation, or
     * for every agent and principal if these cannot be read, so that it is never ignored silently.
     */
    private static boolean invalidDocumentConcerns(byte[] document, Subject subject) {
        JsonValue root;
        try {
            root = JsonParser.strictAllowingNoncharacters(document);
        } catch (JsonException e) {
            return true;
        }
        if (root instanceof JObject o && o.get("agent") instanceof JObject agent
                && agent.get("client_id") instanceof JString clientId && o.get("principal") instanceof JString p) {
            return clientId.value().equals(subject.clientId()) && p.value().equals(subject.principal());
        }
        return true;
    }
}
