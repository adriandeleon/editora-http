package com.editora.http;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.function.BooleanSupplier;

import static com.editora.http.support.Messages.tr;

/**
 * The one-shot listener a browser sign-in returns to (RFC 8252's loopback redirect): it listens on the Redirect URL's
 * loopback address and port, answers the browser's request for the Redirect URL's path with a short page, and hands
 * back that request's query parameters. For the Implicit grant, whose answer is in the URL's fragment (which a browser
 * never sends), the first page is a line of script that sends the fragment back as a query. Nothing else is served,
 * and it stops listening when closed.
 */
final class OAuthLoopback implements AutoCloseable {

    /** Marks the request the Implicit page makes with the fragment as its query. */
    static final String FRAGMENT_MARK = "_fragment";

    /** The most a browser's request head may be: a long state and code fit many times over. */
    private static final int MAX_HEAD = 16 * 1024;

    private final ServerSocket server;
    private final String path;
    private final String id;

    private OAuthLoopback(ServerSocket server, String path, String id) {
        this.server = server;
        this.path = path;
        this.id = id;
    }

    /**
     * The Redirect URL of configuration {@code id}, checked: {@code http://} on {@code localhost}, {@code 127.0.0.1}
     * or {@code [::1]}, with a port.
     */
    static URI redirect(String id, String url) {
        URI uri;
        try {
            uri = URI.create(url.strip());
        } catch (IllegalArgumentException bad) {
            throw new OAuth2.Failure(tr("http.oauth.badUrl", id, url));
        }
        String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
        boolean loopback = host.equals("localhost") || host.equals("127.0.0.1") || host.equals("[::1]");
        if (!"http".equalsIgnoreCase(uri.getScheme()) || !loopback || uri.getPort() <= 0) {
            throw new OAuth2.Failure(tr("http.oauth.redirectNotLoopback", id, url));
        }
        return uri;
    }

    /** Starts listening for {@code redirect} (from {@link #redirect}). */
    static OAuthLoopback open(String id, URI redirect) {
        String host = redirect.getHost().toLowerCase(Locale.ROOT);
        try {
            InetAddress address = host.equals("[::1]")
                    ? InetAddress.getByName("::1")
                    : InetAddress.getByName("127.0.0.1"); // localhost too: never every interface
            ServerSocket server = new ServerSocket();
            server.setReuseAddress(true);
            server.bind(new InetSocketAddress(address, redirect.getPort()), 8);
            String path = redirect.getRawPath() == null || redirect.getRawPath().isEmpty() ? "/" : redirect.getRawPath();
            return new OAuthLoopback(server, path, id);
        } catch (IOException e) {
            throw new OAuth2.Failure(tr(
                    "http.oauth.listen", id, redirect.getHost() + ":" + redirect.getPort(), String.valueOf(e.getMessage())));
        }
    }

    /**
     * Waits for the browser to come back, up to {@code timeout} or until {@code cancelled}, and returns the query
     * parameters it brought ({@code code} and {@code state}, or {@code error}; for {@code implicit}, the fragment's
     * {@code access_token} and the rest).
     */
    Map<String, String> await(boolean implicit, Duration timeout, BooleanSupplier cancelled) {
        Instant deadline = Instant.now().plus(timeout);
        try {
            server.setSoTimeout(100);
        } catch (IOException e) {
            throw new OAuth2.Failure(tr("http.oauth.listen", id, server.getLocalSocketAddress(), e.getMessage()));
        }
        while (true) {
            if (cancelled.getAsBoolean()) {
                throw new OAuth2.Failure(HttpClientService.CANCELLED);
            }
            if (Instant.now().isAfter(deadline)) {
                throw new OAuth2.Failure(tr("http.oauth.timeout", id, timeout.toMinutes()));
            }
            try (Socket socket = server.accept()) {
                socket.setSoTimeout(5_000);
                Map<String, String> answer = answer(socket, implicit);
                if (answer != null) {
                    return answer;
                }
            } catch (SocketTimeoutException nobodyYet) {
                // look at the deadline and the cancel flag again
            } catch (IOException brokenConnection) {
                // a browser that went away mid-request: wait for the next one
            }
        }
    }

    /** Serves one browser request; the parameters when it was the answer, else null. */
    private Map<String, String> answer(Socket socket, boolean implicit) throws IOException {
        String target = requestTarget(socket.getInputStream());
        OutputStream out = socket.getOutputStream();
        if (target == null) {
            respond(out, 400, page(tr("http.oauth.page.failed")));
            return null;
        }
        int q = target.indexOf('?');
        String requestPath = q < 0 ? target : target.substring(0, q);
        Map<String, String> params = query(q < 0 ? "" : target.substring(q + 1));
        if (!requestPath.equals(path)) {
            respond(out, 404, page(""));
            return null;
        }
        if (implicit && !params.containsKey(FRAGMENT_MARK) && !params.containsKey("error")) {
            respond(out, 200, fragmentPage());
            return null;
        }
        boolean failed = params.containsKey("error");
        respond(out, 200, page(tr(failed ? "http.oauth.page.failed" : "http.oauth.page.done")));
        params.remove(FRAGMENT_MARK);
        return params;
    }

    /** The target of a {@code GET} request line, or null for anything else. */
    private static String requestTarget(InputStream in) throws IOException {
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        int previous = -1;
        int b;
        while ((b = in.read()) >= 0 && head.size() < MAX_HEAD) {
            if (b == '\n' && previous == '\r' || b == '\n' && previous == '\n') {
                break; // only the request line is needed
            }
            head.write(b);
            previous = b;
        }
        String line = head.toString(StandardCharsets.ISO_8859_1).strip();
        String[] parts = line.split(" ");
        if (parts.length < 2 || !parts[0].equals("GET")) {
            return null;
        }
        return parts[1];
    }

    private static void respond(OutputStream out, int status, String html) throws IOException {
        byte[] body = html.getBytes(StandardCharsets.UTF_8);
        String reason = status == 200 ? "OK" : status == 404 ? "Not Found" : "Bad Request";
        String head = "HTTP/1.1 " + status + " " + reason + "\r\n"
                + "Content-Type: text/html; charset=utf-8\r\n"
                + "Content-Length: " + body.length + "\r\n"
                + "Cache-Control: no-store\r\n"
                + "Referrer-Policy: no-referrer\r\n"
                + "Connection: close\r\n\r\n";
        out.write(head.getBytes(StandardCharsets.ISO_8859_1));
        out.write(body);
        out.flush();
    }

    private static String page(String message) {
        return "<!doctype html><html><head><meta charset=\"utf-8\"><title>" + escape(message) + "</title></head>"
                + "<body style=\"font:16px system-ui,sans-serif;margin:3em\"><p>" + escape(message)
                + "</p></body></html>";
    }

    /** The Implicit grant's first page: sends the fragment back as the query, and drops it from the history. */
    private static String fragmentPage() {
        return "<!doctype html><html><head><meta charset=\"utf-8\"></head><body><script>"
                + "location.replace(location.pathname + '?" + FRAGMENT_MARK + "=1&' + location.hash.substring(1));"
                + "</script></body></html>";
    }

    private static String escape(String s) {
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    /** The parameters of a query string or a form-encoded body, decoded; a repeated name keeps its first value. */
    static Map<String, String> query(String query) {
        Map<String, String> out = new LinkedHashMap<>();
        if (query == null || query.isEmpty()) {
            return out;
        }
        for (String pair : query.split("&")) {
            if (pair.isEmpty()) {
                continue;
            }
            int eq = pair.indexOf('=');
            String name = eq < 0 ? pair : pair.substring(0, eq);
            String value = eq < 0 ? "" : pair.substring(eq + 1);
            try {
                out.putIfAbsent(
                        URLDecoder.decode(name, StandardCharsets.UTF_8),
                        URLDecoder.decode(value, StandardCharsets.UTF_8));
            } catch (IllegalArgumentException malformed) {
                // a malformed escape: that pair is left out
            }
        }
        return out;
    }

    @Override
    public void close() {
        try {
            server.close();
        } catch (IOException ignored) {
            // nothing more to do: it no longer listens either way
        }
    }
}
