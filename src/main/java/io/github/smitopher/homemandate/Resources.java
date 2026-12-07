/*
 * Copyright 2026 Christopher Smith
 * SPDX-License-Identifier: Apache-2.0
 */
package io.github.smitopher.homemandate;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;

import io.github.smitopher.homemandate.json.JsonException;
import io.github.smitopher.homemandate.json.JsonParser;
import io.github.smitopher.homemandate.json.JsonValue;

/**
 * Normative data files of the specification, copied unchanged from the tag this library conforms to.
 *
 * @author Christopher Smith - Initial contribution
 */
final class Resources {

    private Resources() {
    }

    static JsonValue.JObject json(String name) {
        try (InputStream in = Resources.class.getResourceAsStream(name)) {
            if (in == null) {
                throw new IllegalStateException("missing resource " + name);
            }
            return (JsonValue.JObject) JsonParser.lenient(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (JsonException e) {
            throw new IllegalStateException("malformed resource " + name, e);
        }
    }
}
