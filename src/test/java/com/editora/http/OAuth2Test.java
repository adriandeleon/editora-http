package com.editora.http;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import com.editora.http.support.Messages;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * OAuth 2.0 end to end against an authorization server on 127.0.0.1: each grant type acquires its token the way the
 * server expects, the token goes out in the request, is kept and refreshed, and a configuration that cannot work keeps
 * the request unsent with the reason. The "browser" is a test agent that follows the sign-in URL the way a user's
 * browser would.
 */
class OAuth2Test {

    private HttpServer server;
    private int port;
    private int redirectPort;
    private final List<String> tokenRequests = new CopyOnWriteArrayList<>();
    private final List<String> apiAuth = new CopyOnWriteArrayList<>();
    private final AtomicInteger devicePolls = new AtomicInteger();
    private final AtomicReference<String> challenge = new AtomicReference<>();
    private HttpClientService svc;

    @BeforeEach
    void start() throws Exception {
        Messages.init("en");
        OAuth2.forgetTokens();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/token", this::token);
        server.createContext("/device", ex -> reply(
                ex,
                200,
                "{\"device_code\":\"dc\",\"user_code\":\"ABCD-1234\",\"verification_uri\":\"http://127.0.0.1:" + port
                        + "/verify\",\"interval\":0,\"expires_in\":60}"));
        server.createContext("/api", ex -> {
            String auth = ex.getRequestHeaders().getFirst("Authorization");
            apiAuth.add(auth == null ? "" : auth);
            reply(ex, 200, "{}");
        });
        server.start();
        port = server.getAddress().getPort();
        try (ServerSocket free = new ServerSocket(0)) {
            redirectPort = free.getLocalPort();
        }
        svc = new HttpClientService(Runnable::run);
    }

    @AfterEach
    void stop() {
        svc.shutdown();
        server.stop(0);
        OAuth2.forgetTokens();
        OAuth2.signInTimeout = Duration.ofMinutes(5);
    }

    /** The token endpoint: answers by grant type, and records what it was sent. */
    private void token(HttpExchange ex) throws IOException {
        String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
        String auth = ex.getRequestHeaders().getFirst("Authorization");
        String extra = ex.getRequestHeaders().getFirst("X-Extra");
        tokenRequests.add(body + (auth == null ? "" : " auth=" + auth) + (extra == null ? "" : " x-extra=" + extra));
        Map<String, String> form = OAuthLoopback.query(body);
        String json =
                switch (form.getOrDefault("grant_type", "")) {
                    case "client_credentials" -> "{\"access_token\":\"cc-1\",\"expires_in\":3600}";
                    case "password" ->
                        "secret".equals(form.get("password"))
                                ? "{\"access_token\":\"pw-" + form.get("username") + "\"}"
                                : "{\"error\":\"invalid_grant\",\"error_description\":\"wrong password\"}";
                    case "authorization_code" ->
                        "the-code".equals(form.get("code"))
                                        && OAuth2.s256(form.getOrDefault("code_verifier", ""))
                                                .equals(challenge.get())
                                ? "{\"access_token\":\"ac-1\",\"refresh_token\":\"r1\",\"id_token\":\"id-1\","
                                        + "\"expires_in\":1}"
                                : "{\"error\":\"invalid_grant\"}";
                    case "refresh_token" ->
                        "r1".equals(form.get("refresh_token"))
                                ? "access_token=ac-refreshed&expires_in=3600" // form-encoded, as older servers answer
                                : "{\"error\":\"invalid_grant\"}";
                    case "urn:ietf:params:oauth:grant-type:device_code" ->
                        devicePolls.incrementAndGet() < 3
                                ? "{\"error\":\"authorization_pending\"}"
                                : "{\"access_token\":\"dev-1\"}";
                    default -> "{\"error\":\"unsupported_grant_type\"}";
                };
        reply(ex, json.contains("\"error\"") ? 400 : 200, json);
    }

    private static void reply(HttpExchange ex, int status, String body) throws IOException {
        byte[] out = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders()
                .add("Content-Type", body.startsWith("{") ? "application/json" : "application/x-www-form-urlencoded");
        ex.sendResponseHeaders(status, out.length);
        ex.getResponseBody().write(out);
        ex.close();
    }

    private String host() {
        return "http://127.0.0.1:" + port;
    }

    private String redirect() {
        return "http://127.0.0.1:" + redirectPort + "/callback";
    }

    /** The "dev" environment of a public env file holding {@code auth} under Security.Auth, plus {@code password}. */
    private static Map<String, String> env(String auth) {
        return HttpEnv.merged(
                "{\"dev\": {\"password\": \"secret\", \"Security\": {\"Auth\": " + auth + "}}}", "", "dev");
    }

    private com.editora.http.HttpExchange send(String request, Map<String, String> env) throws Exception {
        HttpFile.Parsed req = HttpFile.parseRequest(HttpFile.parse(request).get(0));
        AtomicReference<com.editora.http.HttpExchange> got = new AtomicReference<>();
        CountDownLatch done = new CountDownLatch(1);
        svc.run(req, env, null, new CapturedResponses(), SecretGate.UNCHECKED, ex -> {
            got.set(ex);
            done.countDown();
        });
        assertTrue(done.await(30, TimeUnit.SECONDS));
        return got.get();
    }

    private String api(String ref) {
        return "GET " + host() + "/api\nAuthorization: Bearer {{" + ref + "}}\n";
    }

    /** A browser: follows the sign-in to the Redirect URL with {@code answer} as the server would. */
    private static final class Browser implements OAuth2.Agent {
        final List<URI> opened = new CopyOnWriteArrayList<>();
        final List<String> codes = new CopyOnWriteArrayList<>();
        final List<String> pages = new CopyOnWriteArrayList<>();
        volatile boolean ended;
        private final java.util.function.Function<Map<String, String>, String> answer;
        private final boolean fragment;

        Browser(java.util.function.Function<Map<String, String>, String> answer, boolean fragment) {
            this.answer = answer;
            this.fragment = fragment;
        }

        @Override
        public void browse(URI uri) {
            opened.add(uri);
            if (answer == null) {
                return;
            }
            Map<String, String> q = OAuthLoopback.query(uri.getRawQuery());
            Thread.ofVirtual().start(() -> {
                try (HttpClient c = HttpClient.newHttpClient()) {
                    String back = q.get("redirect_uri");
                    if (fragment) {
                        pages.add(get(c, back)); // the page that sends the fragment back
                        pages.add(get(c, back + "?" + OAuthLoopback.FRAGMENT_MARK + "=1&" + answer.apply(q)));
                    } else {
                        get(c, back + "/elsewhere"); // a stray request first: not the answer
                        pages.add(get(c, back + "?" + answer.apply(q)));
                    }
                } catch (Exception e) {
                    pages.add("failed: " + e);
                }
            });
        }

        private static String get(HttpClient c, String url) throws Exception {
            return c.send(HttpRequest.newBuilder(URI.create(url)).build(), HttpResponse.BodyHandlers.ofString())
                    .body();
        }

        @Override
        public void showDeviceCode(String configId, String userCode, URI verificationUri) {
            codes.add(configId + " " + userCode + " " + verificationUri);
        }

        @Override
        public void signInEnded() {
            ended = true;
        }
    }

    // --- references ---

    @Test
    void tokenReferencesAreRecognized() {
        assertEquals(new OAuth2.Ref("api", false), OAuth2.ref("$auth.token(\"api\")"));
        assertEquals(new OAuth2.Ref("my id", true), OAuth2.ref(" $auth.idToken( 'my id' ) "));
        assertNull(OAuth2.ref("$auth.token(api)"));
        assertNull(OAuth2.ref("$uuid"));
        Map<String, String> env = env("{\"api\": {\"Type\": \"Mock\", \"Token\": \"t\"}}");
        assertEquals(List.of("api"), OAuth2.configIds(env));
        assertNull(OAuth2.problem("$auth.token(\"api\")", env));
        assertNotNull(OAuth2.problem("$auth.token(\"other\")", env));
        assertNotNull(OAuth2.problem("$auth.token", env));
    }

    @Test
    void aPreviewOrADryRunKeepsTheReferenceAsWritten() {
        Map<String, String> env = env("{\"api\": {\"Type\": \"Mock\", \"Token\": \"t\"}}");
        HttpVars.Scope scope = HttpVars.scope(env, List.of(), ZonedDateTime.now(), null, null);
        HttpVars.Unresolved sink = new HttpVars.Unresolved();
        String out = HttpVars.substitute(
                "Bearer {{$auth.token(\"api\")}}", scope, ZonedDateTime.now(), null, null, sink);
        assertEquals("Bearer {{$auth.token(\"api\")}}", out);
        assertTrue(sink.isEmpty());
    }

    @Test
    void theVariableIndexKnowsTokenReferences() {
        Map<String, String> env = env("{\"api\": {\"Type\": \"Mock\", \"Token\": \"t\"}}");
        HttpVariableIndex.Context ctx = new HttpVariableIndex.Context(env, null);
        String text = "GET http://h/\nA: {{$auth.token(\"api\")}}\nB: {{$auth.token(\"nope\")}}\n";
        List<HttpVariableIndex.Problem> problems = HttpVariableIndex.unresolved(text, ctx, ZonedDateTime.now());
        assertEquals(1, problems.size(), problems.toString());
        assertTrue(problems.get(0).reference().contains("nope"));
    }

    // --- grant types ---

    @Test
    void mockTokensNeedNoServer() throws Exception {
        Map<String, String> env = env("{\"m\": {\"Type\": \"Mock\", \"Token\": \"mock-1\", \"ID Token\": \"mid\"}}");
        send(api("$auth.token(\"m\")"), env);
        send(api("$auth.idToken(\"m\")"), env);
        assertEquals(List.of("Bearer mock-1", "Bearer mid"), apiAuth);
        assertTrue(tokenRequests.isEmpty());
    }

    @Test
    void clientCredentialsAreSentAsBasicAndTheTokenIsKept() throws Exception {
        Map<String, String> env = env("{\"cc\": {\"Type\": \"OAuth2\", \"Grant Type\": \"Client Credentials\","
                + " \"Token URL\": \"" + host() + "/token\", \"Client ID\": \"app\", \"Client Secret\": \"s e\","
                + " \"Scope\": \"read write\"}}");
        com.editora.http.HttpExchange first = send(api("$auth.token(\"cc\")"), env);
        send(api("$auth.token(\"cc\")"), env);
        assertEquals(List.of("Bearer cc-1", "Bearer cc-1"), apiAuth);
        assertEquals(1, tokenRequests.size(), "acquired once, then kept");
        String basic = "Basic " + Base64.getEncoder().encodeToString("app:s+e".getBytes(StandardCharsets.UTF_8));
        assertEquals("grant_type=client_credentials&scope=read+write auth=" + basic, tokenRequests.get(0));
        assertTrue(first.details().secretValues().contains("cc-1"), "masked in what is kept");
    }

    @Test
    void thePasswordGrantTakesItsValuesFromTheEnvironment() throws Exception {
        Map<String, String> env = env("{\"pw\": {\"Type\": \"OAuth2\", \"Grant Type\": \"Password\","
                + " \"Token URL\": \"" + host() + "/token\", \"Client ID\": \"app\", \"Client Secret\": \"s\","
                + " \"Client Credentials\": \"in body\", \"Username\": \"ann\", \"Password\": \"{{password}}\","
                + " \"Custom Request Parameters\": {\"audience\": {\"Value\": \"api\", \"Use\": \"In Token Request\"},"
                + " \"resource\": [\"r1\", \"r2\"], \"prompt\": {\"Value\": \"login\", \"Use\": \"In Auth Request\"}},"
                + " \"Custom Request Headers\": {\"X-Extra\": \"yes\"}}}");
        send(api("$auth.token(\"pw\")"), env);
        assertEquals(List.of("Bearer pw-ann"), apiAuth);
        assertEquals(
                "grant_type=password&username=ann&password=secret&client_id=app&client_secret=s"
                        + "&audience=api&resource=r1&resource=r2 x-extra=yes",
                tokenRequests.get(0));
    }

    @Test
    void authorizationCodeWithPkceSignsInThroughTheBrowserAndRefreshes() throws Exception {
        Browser browser = new Browser(
                q -> {
                    challenge.set(q.get("code_challenge"));
                    return "code=the-code&state=" + q.get("state");
                },
                false);
        svc.setOAuthAgent(browser);
        Map<String, String> env = env("{\"ac\": {\"Type\": \"OAuth2\", \"Grant Type\": \"Authorization Code\","
                + " \"Auth URL\": \"" + host() + "/authorize?tenant=t\", \"Token URL\": \"" + host() + "/token\","
                + " \"Redirect URL\": \"" + redirect() + "\", \"Client ID\": \"app\", \"Scope\": \"openid\","
                + " \"PKCE\": true}}");
        com.editora.http.HttpExchange ex = send(api("$auth.token(\"ac\")"), env);
        assertNull(ex.result().error(), String.valueOf(ex.result().error()));
        assertEquals(List.of("Bearer ac-1"), apiAuth);
        URI opened = browser.opened.get(0);
        Map<String, String> q = OAuthLoopback.query(opened.getRawQuery());
        assertEquals("t", q.get("tenant"));
        assertEquals("code", q.get("response_type"));
        assertEquals("S256", q.get("code_challenge_method"));
        assertEquals(redirect(), q.get("redirect_uri"));
        assertTrue(browser.ended);
        assertTrue(browser.pages.get(0).contains("Signed in"), browser.pages.toString());
        assertTrue(tokenRequests.get(0).contains("client_id=app"), "a public client names itself in the body");

        // The token expired at once (expires_in 1): the next use refreshes it, with no second sign-in.
        send(api("$auth.token(\"ac\")"), env);
        assertEquals("Bearer ac-refreshed", apiAuth.get(1));
        assertEquals(1, browser.opened.size());
        assertTrue(tokenRequests.get(1).startsWith("grant_type=refresh_token&refresh_token=r1"));
    }

    @Test
    void theIdTokenIsUsedWhenAskedFor() throws Exception {
        svc.setOAuthAgent(new Browser(
                q -> {
                    challenge.set(q.get("code_challenge"));
                    return "code=the-code&state=" + q.get("state");
                },
                false));
        Map<String, String> env = env("{\"ac\": {\"Type\": \"OAuth2\", \"Grant Type\": \"Authorization Code\","
                + " \"Auth URL\": \"" + host() + "/authorize\", \"Token URL\": \"" + host() + "/token\","
                + " \"Redirect URL\": \"" + redirect() + "\", \"Client ID\": \"app\", \"PKCE\": true,"
                + " \"Use ID Token\": true}}");
        send(api("$auth.token(\"ac\")"), env);
        assertEquals(List.of("Bearer id-1"), apiAuth);
    }

    @Test
    void theImplicitGrantReadsTheTokenFromTheFragment() throws Exception {
        Browser browser = new Browser(q -> "access_token=imp-1&expires_in=60&state=" + q.get("state"), true);
        svc.setOAuthAgent(browser);
        Map<String, String> env = env("{\"im\": {\"Type\": \"OAuth2\", \"Grant Type\": \"Implicit\","
                + " \"Auth URL\": \"" + host() + "/authorize\", \"Redirect URL\": \"" + redirect() + "\","
                + " \"Client ID\": \"app\"}}");
        send(api("$auth.token(\"im\")"), env);
        assertEquals(List.of("Bearer imp-1"), apiAuth);
        assertEquals("token", OAuthLoopback.query(browser.opened.get(0).getRawQuery()).get("response_type"));
        assertTrue(browser.pages.get(0).contains("location.hash"), "the first page sends the fragment back");
        assertTrue(tokenRequests.isEmpty());
    }

    @Test
    void theDeviceFlowShowsTheCodeAndPollsUntilSignedIn() throws Exception {
        Browser browser = new Browser(null, false);
        svc.setOAuthAgent(browser);
        Map<String, String> env = env("{\"dev\": {\"Type\": \"OAuth2\", \"Grant Type\": \"Device Authorization\","
                + " \"Device Auth URL\": \"" + host() + "/device\", \"Token URL\": \"" + host() + "/token\","
                + " \"Client ID\": \"app\", \"Client Credentials\": \"none\"}}");
        send(api("$auth.token(\"dev\")"), env);
        assertEquals(List.of("Bearer dev-1"), apiAuth);
        assertEquals(List.of("dev ABCD-1234 " + host() + "/verify"), browser.codes);
        assertEquals(URI.create(host() + "/verify"), browser.opened.get(0));
        assertEquals(3, devicePolls.get());
        assertTrue(browser.ended);
    }

    // --- what cannot work ---

    @Test
    void aRequestWhoseTokenCannotBeHadIsNotSent() throws Exception {
        com.editora.http.HttpExchange unknown =
                send(api("$auth.token(\"nope\")"), env("{\"api\": {\"Type\": \"Mock\", \"Token\": \"t\"}}"));
        assertTrue(unknown.result().error().contains("nope"), unknown.result().error());
        assertTrue(unknown.result().error().startsWith("Not sent"));

        com.editora.http.HttpExchange missing = send(
                api("$auth.token(\"cc\")"),
                env("{\"cc\": {\"Type\": \"OAuth2\", \"Grant Type\": \"Client Credentials\", \"Client ID\": \"a\"}}"));
        assertTrue(missing.result().error().contains("Token URL"), missing.result().error());

        com.editora.http.HttpExchange refused = send(
                api("$auth.token(\"pw\")"),
                env("{\"pw\": {\"Type\": \"OAuth2\", \"Grant Type\": \"Password\", \"Token URL\": \"" + host()
                        + "/token\", \"Client ID\": \"a\", \"Username\": \"ann\", \"Password\": \"wrong\"}}"));
        assertTrue(refused.result().error().contains("invalid_grant: wrong password"), refused.result().error());

        com.editora.http.HttpExchange badGrant = send(
                api("$auth.token(\"x\")"),
                env("{\"x\": {\"Type\": \"OAuth2\", \"Grant Type\": \"Magic\", \"Client ID\": \"a\"}}"));
        assertTrue(badGrant.result().error().contains("Magic"), badGrant.result().error());
        assertTrue(apiAuth.isEmpty(), "nothing was sent");
    }

    @Test
    void theRedirectUrlMustBeALoopbackAddressWithAPort() throws Exception {
        svc.setOAuthAgent(new Browser(null, false));
        com.editora.http.HttpExchange ex = send(
                api("$auth.token(\"ac\")"),
                env("{\"ac\": {\"Type\": \"OAuth2\", \"Grant Type\": \"Authorization Code\", \"Auth URL\": \"" + host()
                        + "/a\", \"Token URL\": \"" + host() + "/token\", \"Client ID\": \"a\","
                        + " \"Redirect URL\": \"https://oauth.example.com/callback\"}}"));
        assertTrue(ex.result().error().contains("https://oauth.example.com/callback"), ex.result().error());
    }

    @Test
    void aSignInThatNeverComesBackTimesOut() throws Exception {
        OAuth2.signInTimeout = Duration.ofMillis(300);
        Browser browser = new Browser(null, false);
        svc.setOAuthAgent(browser);
        com.editora.http.HttpExchange ex = send(
                api("$auth.token(\"ac\")"),
                env("{\"ac\": {\"Type\": \"OAuth2\", \"Grant Type\": \"Authorization Code\", \"Auth URL\": \"" + host()
                        + "/a\", \"Token URL\": \"" + host() + "/token\", \"Client ID\": \"a\","
                        + " \"Redirect URL\": \"" + redirect() + "\"}}"));
        assertTrue(ex.result().error().contains("did not finish"), ex.result().error());
        assertTrue(browser.ended);
    }

    @Test
    void withoutABrowserTheMessageGivesTheSignInPage() throws Exception {
        com.editora.http.HttpExchange ex = send(
                api("$auth.token(\"ac\")"),
                env("{\"ac\": {\"Type\": \"OAuth2\", \"Grant Type\": \"Authorization Code\", \"Auth URL\": \"" + host()
                        + "/a\", \"Token URL\": \"" + host() + "/token\", \"Client ID\": \"a\","
                        + " \"Redirect URL\": \"" + redirect() + "\"}}"));
        assertTrue(ex.result().error().contains(host() + "/a?response_type=code"), ex.result().error());
    }

    @Test
    void acquiringByHandWorksWhenAutomaticAcquisitionIsOff() throws Exception {
        Map<String, String> env = env("{\"cc\": {\"Type\": \"OAuth2\", \"Grant Type\": \"Client Credentials\","
                + " \"Token URL\": \"" + host() + "/token\", \"Client ID\": \"app\", \"Client Secret\": \"s\","
                + " \"Acquire Automatically\": false}}");
        com.editora.http.HttpExchange before = send(api("$auth.token(\"cc\")"), env);
        assertTrue(before.result().error().contains("Acquire Automatically"), before.result().error());
        OAuth2.Acquired got = OAuth2.acquire("cc", env, null, OAuth2.Agent.NONE, () -> false);
        assertEquals("cc", got.id());
        assertNotNull(got.expires());
        send(api("$auth.token(\"cc\")"), env);
        assertEquals(List.of("Bearer cc-1"), apiAuth);
        OAuth2.forgetTokens();
        assertFalse(send(api("$auth.token(\"cc\")"), env).result().error() == null);
    }

    @Test
    void aTokenInsideAnEnvironmentValueIsReported() throws Exception {
        Map<String, String> env = new java.util.LinkedHashMap<>(env("{\"m\": {\"Type\": \"Mock\", \"Token\": \"t\"}}"));
        env.put("bearer", "Bearer {{$auth.token(\"m\")}}");
        com.editora.http.HttpExchange ex =
                send("GET " + host() + "/api\nAuthorization: {{bearer}}\n", env);
        assertTrue(
                ex.result().warnings().stream().anyMatch(w -> w.contains("environment value")),
                ex.result().warnings().toString());
    }

    @Test
    void theFormAndQueryHelpersEncodeAndDecode() {
        List<String[]> pairs = new ArrayList<>();
        pairs.add(new String[] {"a b", "c&d=e"});
        assertEquals("a+b=c%26d%3De", OAuth2.encode(pairs));
        assertEquals(Map.of("a b", "c&d=e"), OAuthLoopback.query("a+b=c%26d%3De"));
        assertEquals("http://h/a?x=1&y=2", OAuth2.withQuery("http://h/a?x=1#frag", List.<String[]>of(new String[] {"y", "2"}))
                .toString());
        assertEquals(43, OAuth2.random(32).length());
        // RFC 7636 appendix B
        assertEquals(
                "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                OAuth2.s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));
        assertEquals(Map.of("access_token", "a", "expires_in", "5"), OAuth2.members("{\"access_token\":\"a\",\"expires_in\":5}"));
    }
}
