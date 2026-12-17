package com.editora.http;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import com.editora.http.support.Messages;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Redirects end to end, against two loopback servers on different ports — two origins. The JDK client, left to follow
 * redirects itself, sent every custom header ({@code X-Api-Key}, {@code PRIVATE-TOKEN}, …) on to whatever host a
 * {@code Location} named; only the headers that carry no credential may go to another origin now
 * ({@link RedirectPolicy}).
 */
class HttpRedirectIntegrationTest {

    private HttpServer a;
    private HttpServer b;
    private HttpClientService svc;
    /** What each server's {@code /echo} received: the request line, then its headers in lower case, then the body. */
    private final List<String> seen = new CopyOnWriteArrayList<>();

    private final List<String> loops = new CopyOnWriteArrayList<>();

    @BeforeAll
    static void english() {
        Messages.init("en");
    }

    @BeforeEach
    void start() throws IOException {
        a = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        b = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        ExecutorService pool = Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "test-redirect-server");
            t.setDaemon(true);
            return t;
        });
        a.setExecutor(pool);
        b.setExecutor(pool);
        for (HttpServer s : List.of(a, b)) {
            s.createContext("/echo", ex -> {
                StringBuilder sb = new StringBuilder(ex.getRequestMethod() + " " + ex.getRequestURI() + "\n");
                ex.getRequestHeaders()
                        .forEach((k, v) -> sb.append(k.toLowerCase(Locale.ROOT))
                                .append(": ")
                                .append(String.join(",", v))
                                .append('\n'));
                sb.append('\n').append(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                seen.add(sb.toString());
                reply(ex, 200, sb.toString());
            });
            // /to?status=N&url=… answers N with Location: url
            s.createContext("/to", ex -> {
                Map<String, String> q = query(ex.getRequestURI().getRawQuery());
                ex.getRequestBody().readAllBytes();
                String target = java.net.URLDecoder.decode(q.get("url"), StandardCharsets.UTF_8);
                ex.getResponseHeaders().add("Location", target);
                reply(ex, Integer.parseInt(q.getOrDefault("status", "302")), "");
            });
        }
        a.createContext("/loop", ex -> {
            loops.add(ex.getRequestURI().toString());
            ex.getResponseHeaders().add("Location", "/loop");
            reply(ex, 302, "");
        });
        a.createContext("/nowhere", ex -> reply(ex, 302, "no location"));
        a.start();
        b.start();
        svc = new HttpClientService(Runnable::run);
    }

    @AfterEach
    void stop() {
        svc.shutdown();
        a.stop(0);
        b.stop(0);
    }

    private static void reply(com.sun.net.httpserver.HttpExchange ex, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
        if (bytes.length > 0) {
            ex.getResponseBody().write(bytes);
        }
        ex.close();
    }

    private static Map<String, String> query(String raw) {
        Map<String, String> out = new java.util.HashMap<>();
        if (raw != null) {
            for (String pair : raw.split("&")) {
                int eq = pair.indexOf('=');
                out.put(pair.substring(0, eq), pair.substring(eq + 1));
            }
        }
        return out;
    }

    private String urlA(String path) {
        return "http://127.0.0.1:" + a.getAddress().getPort() + path;
    }

    private String urlB(String path) {
        return "http://127.0.0.1:" + b.getAddress().getPort() + path;
    }

    /** A URL on server A that answers {@code status} with {@code Location: target}. */
    private String redirect(int status, String target) {
        return urlA("/to?status=" + status + "&url=" + java.net.URLEncoder.encode(target, StandardCharsets.UTF_8));
    }

    private HttpExchange run(String fileText) throws Exception {
        HttpFile.Parsed p = HttpFile.parseRequest(HttpFile.parse(fileText).get(0));
        AtomicReference<HttpExchange> got = new AtomicReference<>();
        CountDownLatch done = new CountDownLatch(1);
        svc.run(p, Map.of(), null, new CapturedResponses(), SecretGate.UNCHECKED, ex -> {
            got.set(ex);
            done.countDown();
        });
        assertTrue(done.await(30, TimeUnit.SECONDS), "the request should have completed");
        return got.get();
    }

    private static final String CREDENTIALS = "X-Api-Key: key-value-1\n"
            + "PRIVATE-TOKEN: token-value-2\n"
            + "Authorization: Bearer bearer-value-3\n"
            + "Cookie: session=cookie-value-4\n"
            + "Accept: application/json\n"
            + "User-Agent: redirect-test\n";

    @Test
    void aRedirectToAnotherOriginDropsTheCredentialsAndKeepsTheGenericHeaders() throws Exception {
        HttpExchange ex = run("GET " + redirect(302, urlB("/echo")) + "\n" + CREDENTIALS);
        assertEquals(200, ex.result().status(), ex.result().warnings().toString());
        String got = ex.result().body();
        assertFalse(got.contains("x-api-key"), got);
        assertFalse(got.contains("private-token"), got);
        assertFalse(got.contains("authorization"), got);
        assertFalse(got.contains("cookie"), got);
        assertFalse(got.contains("value-"), got);
        assertTrue(got.contains("accept: application/json"), got);
        assertTrue(got.contains("user-agent: redirect-test"), got);
        assertEquals(urlB("/echo"), ex.details().finalUrl());
        String w = String.join(" | ", ex.result().warnings());
        assertTrue(w.contains("127.0.0.1:" + b.getAddress().getPort()), w);
        assertTrue(w.contains("X-Api-Key, PRIVATE-TOKEN, Authorization, Cookie"), w);
        assertFalse(w.contains("value-"), "header names only, never values: " + w);
        assertFalse(w.contains("Accept") || w.contains("User-Agent"), w);
        // what the request sent, as the panel, History and Copy as cURL show it, is the request as written
        assertTrue(ex.headers().stream().anyMatch(h -> h[0].equals("X-Api-Key")));
        assertEquals(redirect(302, urlB("/echo")), ex.url());
    }

    @Test
    void aSameOriginRedirectKeepsEveryHeader() throws Exception {
        HttpExchange ex = run("GET " + redirect(302, "/echo") + "\n" + CREDENTIALS);
        String got = ex.result().body();
        assertTrue(got.contains("x-api-key: key-value-1"), got);
        assertTrue(got.contains("private-token: token-value-2"), got);
        assertTrue(got.contains("authorization: Bearer bearer-value-3"), got);
        assertEquals(urlA("/echo"), ex.details().finalUrl());
        assertTrue(ex.result().warnings().isEmpty(), ex.result().warnings().toString());
    }

    @Test
    void whatWasDroppedStaysDroppedWhenTheChainComesBack() throws Exception {
        // A → B → A: the key does not come back for the last hop either
        String back = urlB("/to?status=302&url=" + java.net.URLEncoder.encode(urlA("/echo"), StandardCharsets.UTF_8));
        HttpExchange ex = run("GET " + redirect(302, back) + "\nX-Api-Key: key-value-1\n");
        assertEquals(urlA("/echo"), ex.details().finalUrl());
        assertFalse(ex.result().body().contains("x-api-key"), ex.result().body());
        String w = String.join(" | ", ex.result().warnings());
        assertTrue(
                w.contains("X-Api-Key")
                        && w.contains("127.0.0.1:" + b.getAddress().getPort()),
                w);
    }

    @Test
    void a303TurnsAPostIntoAGetWithoutItsBody() throws Exception {
        HttpExchange ex = run("POST " + redirect(303, "/echo") + "\nContent-Type: text/plain\n\nhello body\n");
        String got = ex.result().body();
        assertTrue(got.startsWith("GET /echo\n"), got);
        assertFalse(got.contains("hello body"), got);
        assertEquals("POST", ex.method(), "the request is recorded as sent");
    }

    @Test
    void a302TurnsAPostIntoAGet() throws Exception {
        String got = run("POST " + redirect(302, "/echo") + "\nContent-Type: text/plain\n\nhello body\n")
                .result()
                .body();
        assertTrue(got.startsWith("GET /echo\n"), got);
        assertFalse(got.contains("hello body"), got);
    }

    @Test
    void a307Or308KeepsTheMethodAndTheBody() throws Exception {
        for (int status : new int[] {307, 308}) {
            seen.clear();
            String got = run("POST " + redirect(status, "/echo") + "\nContent-Type: text/plain\n\nhello body\n")
                    .result()
                    .body();
            assertTrue(got.startsWith("POST /echo\n"), status + ": " + got);
            assertTrue(got.endsWith("hello body"), status + ": " + got);
            assertTrue(got.contains("content-type: text/plain"), status + ": " + got);
        }
    }

    @Test
    void a307ToAnotherOriginKeepsTheBodyAndItsTypeButNotTheKey() throws Exception {
        String got = run("POST " + redirect(307, urlB("/echo"))
                        + "\nContent-Type: text/plain\nX-Api-Key: key-value-1\n\nhello body\n")
                .result()
                .body();
        assertTrue(got.startsWith("POST /echo\n"), got);
        assertTrue(got.endsWith("hello body"), got);
        assertTrue(got.contains("content-type: text/plain"), got);
        assertFalse(got.contains("x-api-key"), got);
    }

    @Test
    void aRedirectLoopStopsAtTheJdkLimitAndShowsTheLastRedirect() throws Exception {
        HttpExchange ex = run("GET " + urlA("/loop") + "\n");
        assertEquals(302, ex.result().status());
        assertEquals(HttpClientService.REDIRECT_LIMIT, loops.size(), "as many exchanges as the JDK client makes");
        assertTrue(
                ex.result().warnings().stream()
                        .anyMatch(w -> w.contains("Stopped after " + HttpClientService.REDIRECT_LIMIT + " redirects")),
                ex.result().warnings().toString());
    }

    @Test
    void noRedirectStillReturnsThe3xx() throws Exception {
        HttpExchange ex = run("# @no-redirect\nGET " + redirect(302, urlB("/echo")) + "\n" + CREDENTIALS);
        assertEquals(302, ex.result().status());
        assertTrue(seen.isEmpty(), seen.toString());
        assertNull(ex.details().finalUrl());
        assertFalse(ex.details().followRedirects());
        assertTrue(ex.result().warnings().isEmpty(), ex.result().warnings().toString());
    }

    @Test
    void aRedirectWithoutALocationIsShownAsIs() throws Exception {
        HttpExchange ex = run("GET " + urlA("/nowhere") + "\n");
        assertFalse(ex.result().failed(), String.valueOf(ex.result().error()));
        assertEquals(302, ex.result().status());
        assertEquals("no location", ex.result().body());
    }
}
