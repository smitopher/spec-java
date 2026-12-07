// SPDX-License-Identifier: Apache-2.0

package io.github.smitopher.homemandate.harness;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import io.github.smitopher.homemandate.json.JsonWriter;

/**
 * The HTTP binding of the test interface (SPEC-v0 section 10.3) on a loopback address, for
 * {@code mandate-conformance -authzen <url> -control <url>}. Both resources require the bearer token, because whoever
 * reaches the control resource replaces the mandates and the directory, and a PDP answers only callers it has
 * authenticated (section 6).
 *
 * @author Christopher Smith - Initial contribution
 */
public final class PdpServer {

    static final String EVALUATION = "/access/v1/evaluation";
    static final String CONTROL = "/test/state";
    /** Far above any state or request of the cases, so that a caller cannot make the server hold unbounded data. */
    private static final int MAX_BODY = 4 * 1024 * 1024;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final AuthZenPdp pdp = new AuthZenPdp();
    private final byte[] expectedAuthorization;
    private final HttpServer server;

    /**
     * @param address a loopback address; any other is refused, so that agents cannot reach the test PDP
     * @param token the bearer token both resources require
     */
    public PdpServer(InetSocketAddress address, String token) throws IOException {
        InetAddress host = address.getAddress();
        if (host == null || !host.isLoopbackAddress()) {
            throw new IllegalArgumentException("the test PDP listens on a loopback address only: " + address);
        }
        if (token.isEmpty()) {
            throw new IllegalArgumentException("the token is empty");
        }
        this.expectedAuthorization = ("Bearer " + token).getBytes(StandardCharsets.UTF_8);
        this.server = HttpServer.create(address, 0);
        server.createContext(EVALUATION, exchange -> handle(exchange, "POST", true));
        server.createContext(CONTROL, exchange -> handle(exchange, "PUT", false));
    }

    public void start() {
        server.start();
    }

    public void stop() {
        server.stop(0);
    }

    /** The base URL, with the port the server listens on. */
    public String baseUrl() {
        InetSocketAddress a = server.getAddress();
        String host = a.getAddress().getHostAddress();
        return "http://" + (host.contains(":") ? "[" + host + "]" : host) + ":" + a.getPort();
    }

    private void handle(HttpExchange exchange, String method, boolean evaluation) throws IOException {
        try (exchange) {
            String path = exchange.getRequestURI().getPath();
            if (!path.equals(evaluation ? EVALUATION : CONTROL)) {
                exchange.sendResponseHeaders(404, -1);
                return;
            }
            String authorization = exchange.getRequestHeaders().getFirst("Authorization");
            if (authorization == null
                    || !MessageDigest.isEqual(expectedAuthorization, authorization.getBytes(StandardCharsets.UTF_8))) {
                exchange.getResponseHeaders().set("WWW-Authenticate", "Bearer");
                exchange.sendResponseHeaders(401, -1);
                return;
            }
            if (!method.equals(exchange.getRequestMethod())) {
                exchange.getResponseHeaders().set("Allow", method);
                exchange.sendResponseHeaders(405, -1);
                return;
            }
            byte[] body = read(exchange.getRequestBody());
            if (body == null) {
                exchange.sendResponseHeaders(413, -1);
                return;
            }
            AuthZenPdp.Answer answer = evaluation ? pdp.evaluate(body) : pdp.control(body);
            if (answer.body() == null) {
                exchange.sendResponseHeaders(answer.status(), -1);
                return;
            }
            byte[] json = JsonWriter.compact(answer.body()).getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(answer.status(), json.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(json);
            }
        }
    }

    private static byte[] read(InputStream in) throws IOException {
        byte[] body = in.readNBytes(MAX_BODY + 1);
        return body.length > MAX_BODY ? null : body;
    }

    /**
     * {@code --serve-authzen <host>:<port> [--token <token>]}: serves until the process is ended. Without a token, a
     * random one is made. Prints the arguments for the test tool.
     */
    static void serve(String[] args) throws IOException {
        String address = null;
        String token = null;
        for (int i = 0; i + 1 < args.length; i += 2) {
            switch (args[i]) {
                case "--serve-authzen" -> address = args[i + 1];
                case "--token" -> token = args[i + 1];
                default -> throw new IllegalArgumentException("unknown option " + args[i]);
            }
        }
        if (address == null || args.length % 2 != 0) {
            throw new IllegalArgumentException("usage: --serve-authzen <host>:<port> [--token <token>]");
        }
        int colon = address.lastIndexOf(':');
        if (colon < 0) {
            throw new IllegalArgumentException("the address is <host>:<port>: " + address);
        }
        String host = address.substring(0, colon).replaceAll("^\\[|\\]$", "");
        int port = Integer.parseInt(address.substring(colon + 1));
        if (token == null) {
            byte[] random = new byte[32];
            RANDOM.nextBytes(random);
            token = Base64.getUrlEncoder().withoutPadding().encodeToString(random);
        }
        PdpServer server = new PdpServer(new InetSocketAddress(InetAddress.getByName(host), port), token);
        server.start();
        // Section 10.1: the test interface is reported clearly whenever it is offered.
        System.err.println("TEST INTERFACE: this PDP takes its mandates and directory from the control "
                + "resource. Never use it in operation.");
        System.out.println("-authzen " + server.baseUrl() + " -control " + server.baseUrl() + CONTROL
                + " -header 'Authorization: Bearer " + token + "'");
        System.out.flush();
    }
}
