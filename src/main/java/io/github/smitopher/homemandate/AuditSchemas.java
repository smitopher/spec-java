// SPDX-License-Identifier: Apache-2.0

package io.github.smitopher.homemandate;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.Map;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.networknt.schema.ExecutionContext;
import com.networknt.schema.Schema;
import com.networknt.schema.SchemaLocation;
import com.networknt.schema.SchemaRegistry;
import com.networknt.schema.SchemaRegistryConfig;
import com.networknt.schema.dialect.Dialect;
import com.networknt.schema.dialect.Dialects;
import com.networknt.schema.format.Format;

import io.github.smitopher.homemandate.json.JsonValue;
import io.github.smitopher.homemandate.json.JsonValue.JArray;
import io.github.smitopher.homemandate.json.JsonValue.JBool;
import io.github.smitopher.homemandate.json.JsonValue.JNull;
import io.github.smitopher.homemandate.json.JsonValue.JNumber;
import io.github.smitopher.homemandate.json.JsonValue.JObject;
import io.github.smitopher.homemandate.json.JsonValue.JString;

/**
 * The JSON Schemas of the audit entry versions 0 and 1 (SPEC-v0 section 9.1), copied unchanged from the tag this
 * library conforms to.
 * <p>
 * The schemas say that asserting {@code format} is required, so format assertions are on, and {@code date-time} is
 * this library's reading of RFC 3339 under section 3.1 item 0 instead of the validator's own. Entries reach the
 * validator only after the strict reading of section 9.4, which the validator's parser cannot do.
 *
 * @author Christopher Smith - Initial contribution
 */
final class AuditSchemas {

    private static final Format DATE_TIME = new Format() {
        @Override
        public String getName() {
            return "date-time";
        }

        @Override
        public boolean matches(ExecutionContext executionContext, String value) {
            return Timestamps.parse(value) != null;
        }
    };

    private static final Map<Integer, Schema> SCHEMAS;

    static {
        Dialect dialect = Dialect.builder(Dialects.getDraft202012()).format(DATE_TIME).build();
        SchemaRegistry registry = SchemaRegistry.withDialect(dialect,
                b -> b.schemaRegistryConfig(SchemaRegistryConfig.builder().formatAssertionsEnabled(true).build()));
        SCHEMAS = Map.of(0, load(registry, "audit-v0.schema.json"), 1, load(registry, "audit-v1.schema.json"));
    }

    private AuditSchemas() {
    }

    /** Whether the schema of the version is known. */
    static boolean knows(int version) {
        return SCHEMAS.containsKey(version);
    }

    /**
     * Whether the entry conforms to the schema of its version. Every number in the entry must be an integer of a
     * magnitude below 2^53 (the entry has a digest).
     */
    static boolean conforms(int version, JObject entry) {
        Schema schema = SCHEMAS.get(version);
        return schema.validate(node(entry), c -> c.executionConfig(e -> e.formatAssertionsEnabled(true))).isEmpty();
    }

    private static Schema load(SchemaRegistry registry, String name) {
        try (InputStream in = AuditSchemas.class.getResourceAsStream(name)) {
            if (in == null) {
                throw new IllegalStateException("missing resource " + name);
            }
            JsonNode node = new ObjectMapper().readTree(in);
            return registry.getSchema(SchemaLocation.of(node.get("$id").asText()), node);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static JsonNode node(JsonValue v) {
        JsonNodeFactory f = JsonNodeFactory.instance;
        return switch (v) {
            case JObject o -> {
                ObjectNode n = f.objectNode();
                o.members().forEach((k, m) -> n.set(k, node(m)));
                yield n;
            }
            case JArray a -> {
                ArrayNode n = f.arrayNode();
                a.items().forEach(i -> n.add(node(i)));
                yield n;
            }
            case JString s -> f.textNode(s.value());
            case JNumber n -> f.numberNode(n.safeInteger());
            case JBool b -> f.booleanNode(b.value());
            case JNull x -> f.nullNode();
        };
    }
}
