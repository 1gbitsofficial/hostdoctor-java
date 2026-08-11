package com.onegbits.hostdoctor.testing;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * Loopback HTTP server for probe tests. Targets on 127.0.0.1 are refused by
 * safe mode, so every test using this server opts out via safeMode(false) -
 * which is exactly the flag a server admin would set for internal checks.
 */
public final class LocalServer implements AutoCloseable {

    private final HttpServer server;

    private LocalServer(HttpServer server) {
        this.server = server;
    }

    public static LocalServer start() throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.start();
        return new LocalServer(server);
    }

    public LocalServer route(String path, int status, Map<String, String> headers, String body) {
        return route(path, exchange -> respond(exchange, status, headers, body));
    }

    public LocalServer route(String path, HttpHandler handler) {
        server.createContext(path, handler);
        return this;
    }

    /** Redirects to a location that may be relative or absolute. */
    public LocalServer redirect(String path, int status, String location) {
        return route(path, exchange -> respond(exchange, status, Map.of("Location", location), ""));
    }

    public static void respond(HttpExchange exchange, int status, Map<String, String> headers, String body)
        throws IOException {
        for (Map.Entry<String, String> header : headers.entrySet()) {
            exchange.getResponseHeaders().add(header.getKey(), header.getValue());
        }
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        boolean hasBody = bytes.length > 0 && !exchange.getRequestMethod().equals("HEAD");
        exchange.sendResponseHeaders(status, hasBody ? bytes.length : -1);
        if (hasBody) {
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(bytes);
            }
        } else {
            exchange.close();
        }
    }

    public int port() {
        return server.getAddress().getPort();
    }

    /**
     * A loopback port nothing is listening on. Binding and immediately
     * releasing is what makes it deterministic; guessing an adjacent port
     * number is not.
     */
    public static int closedPort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0, 0, InetAddress.getLoopbackAddress())) {
            return socket.getLocalPort();
        }
    }

    public String url(String path) {
        return "http://127.0.0.1:" + port() + path;
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
