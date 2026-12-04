package com.editora.http;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.BooleanSupplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.jspecify.annotations.Nullable;

import static com.editora.http.support.Messages.tr;

/**
 * OAuth 2.0 the way JetBrains writes it: an environment's {@code "Security": {"Auth": {"<id>": {…}}}} describes how to
 * get a token, and a request uses it as {@code {{$auth.token("<id>")}}} (or {@code {{$auth.idToken("<id>")}}}). The
 * token is acquired on the run's worker the first time a request needs it, kept in memory for the rest of the
 * process (never written anywhere), refreshed with its refresh token once it expires, and masked like any secret in
 * what is kept of the run.
 *
 * <p>Grant types: {@code Authorization Code} (with PKCE), {@code Implicit}, {@code Client Credentials},
 * {@code Password} and {@code Device Authorization}, plus {@code "Type": "Mock"} with a fixed {@code Token}. The two
 * browser flows open the user's own browser through the host's {@link Agent} and catch the answer on the Redirect
 * URL, which must be a loopback {@code http://} address with a port ({@link OAuthLoopback}).
 *
 * <p>The configuration's string values are the environment's resolved ones, so {@code "Password": "{{password}}"}
 * takes the password from the private env file.
 */
public final class OAuth2 {

    /** A reference to a token: {@code $auth.token("id")} or {@code $auth.idToken("id")}, quotes single or double. */
    private static final Pattern REF =
            Pattern.compile("\\$auth\\.(token|idToken)\\s*\\(\\s*([\"'])(.*?)\\2\\s*\\)", Pattern.DOTALL);

    /** How long a browser sign-in may take before the request gives up. */
    static Duration signInTimeout = Duration.ofMinutes(5);

    /** A token this close to its expiry counts as expired, so it does not lapse on the way to the server. */
    private static final Duration EXPIRY_MARGIN = Duration.ofSeconds(10);

    /** The most tokens kept: a few per configuration of a session's environments. */
    static final int MAX_TOKENS = 64;

    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(15);
    private static final Duration TOKEN_TIMEOUT = Duration.ofSeconds(60);

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final SecureRandom RANDOM = new SecureRandom();

    /** Acquired tokens by {@link Config#key()}: in memory only. */
    private static final Map<String, Token> TOKENS = new ConcurrentHashMap<>();

    /** One lock per configuration, so two requests needing the same token sign in once. */
    private static final Map<String, Object> LOCKS = new ConcurrentHashMap<>();

    private OAuth2() {}

    // --- references ----------------------------------------------------------------------------------

    /** A token reference: which configuration, and whether the ID token is wanted rather than the access token. */
    public record Ref(String id, boolean idToken) {}

    /** {@code name} (a {@code {{…}}} reference's inside) as a token reference, or null when it is not one. */
    public static @Nullable Ref ref(@Nullable String name) {
        if (name == null) {
            return null;
        }
        Matcher m = REF.matcher(name.strip());
        return m.matches() ? new Ref(m.group(3), m.group(1).equals("idToken")) : null;
    }

    /** Whether {@code name} starts like a token reference ({@code $auth.}), well formed or not. */
    static boolean looksLikeRef(String name) {
        return name != null && name.strip().startsWith("$auth.");
    }

    /**
     * Why {@code {{$auth.…}}} named {@code name} cannot resolve against the environment {@code env} (flattened, as
     * {@link HttpEnv#merged} gives it), or null when it names a configuration the environment has. Static: whether a
     * token can be acquired is only known when it is.
     */
    public static @Nullable String problem(String name, Map<String, String> env) {
        Ref ref = ref(name);
        if (ref == null) {
            return tr("http.oauth.badRef");
        }
        return env.containsKey(configPath(ref.id())) ? null : tr("http.oauth.unknownConfig", ref.id());
    }

    /** The ids of the auth configurations of the environment {@code env} (flattened), in file order. */
    public static List<String> configIds(Map<String, String> env) {
        String auth = env.get("Security.Auth");
        List<String> out = new ArrayList<>();
        if (auth == null) {
            return out;
        }
        try {
            JsonNode node = MAPPER.readTree(auth);
            if (node != null && node.isObject()) {
                node.properties().forEach(e -> {
                    if (e.getValue().isObject()) {
                        out.add(e.getKey());
                    }
                });
            }
        } catch (JsonProcessingException notJson) {
            // a value that is not an object has no configurations
        }
        return out;
    }

    /** Forgets every token acquired so far: the next request that needs one acquires it again. */
    public static void forgetTokens() {
        TOKENS.clear();
        LOCKS.clear();
    }

    // --- the host -------------------------------------------------------------------------------------

    /** What a sign-in needs from the app: a browser, and somewhere to show a device code. */
    public interface Agent {

        /** Has no browser: a browser sign-in fails with the URL in its message. */
        Agent NONE = new Agent() {
            @Override
            public void browse(URI uri) throws IOException {
                throw new IOException("no browser");
            }

            @Override
            public void showDeviceCode(String configId, String userCode, URI verificationUri) {}
        };

        /** Opens {@code uri} in the user's browser. Called on the run's worker. */
        void browse(URI uri) throws IOException;

        /** Shows the code the user enters at {@code verificationUri} for a device sign-in. Called on the worker. */
        void showDeviceCode(String configId, String userCode, URI verificationUri);

        /** Called once a sign-in started with {@link #browse} or {@link #showDeviceCode} has ended, either way. */
        default void signInEnded() {}
    }

    /** Why a token could not be had: the message is the user's ("Auth configuration "api" needs a Token URL"). */
    public static final class Failure extends RuntimeException {
        private static final long serialVersionUID = 1L;

        Failure(String message) {
            super(message, null, false, false);
        }
    }

    /** What {@link #acquire} got. */
    public record Acquired(String id, boolean idToken, boolean refreshable, @Nullable Instant expires) {}

    /**
     * Acquires a fresh token for the configuration {@code id} of the environment {@code envVars} (unresolved, as
     * {@link HttpEnvironments.EnvFiles#variables} gives them; {@code dir} is the request file's folder, for
     * {@code $dotenv}), whatever is kept, and keeps it for the requests that use it. Blocks: call it off the FX thread.
     *
     * @throws Failure why it could not
     */
    public static Acquired acquire(
            String id, Map<String, String> envVars, @Nullable Path dir, Agent agent, BooleanSupplier cancelled) {
        HttpVars.Scope scope = HttpVars.scope(envVars, List.of(), ZonedDateTime.now(), null, dir);
        Tokens tokens = new Tokens(agent, cancelled);
        Config c = Config.read(id, envVars, scope.values());
        Token t = tokens.obtain(c, true);
        return new Acquired(id, t.id() != null, t.refresh() != null, t.expires());
    }

    // --- acquiring --------------------------------------------------------------------------------------

    /** A token as the server gave it. */
    record Token(String access, @Nullable String id, @Nullable String refresh, @Nullable Instant expires) {

        boolean fresh(Instant now) {
            return expires == null || now.plus(EXPIRY_MARGIN).isBefore(expires);
        }
    }

    /** One run's way to tokens: the host's {@link Agent}, and whether the run was cancelled. */
    public static final class Tokens {
        private final Agent agent;
        private final BooleanSupplier cancelled;
        private java.util.function.UnaryOperator<HttpClient.Builder> network = b -> b;

        public Tokens(Agent agent, BooleanSupplier cancelled) {
            this.agent = agent == null ? Agent.NONE : agent;
            this.cancelled = cancelled == null ? () -> false : cancelled;
        }

        /** Sends the token requests through what {@code network} puts on a client (the app's proxy). */
        Tokens through(java.util.function.UnaryOperator<HttpClient.Builder> network) {
            this.network = network == null ? b -> b : network;
            return this;
        }

        /**
         * The token {@code ref} names, acquired or refreshed as needed, with the configuration read from {@code raw}
         * (the environment as written, for its shape) and {@code env} (its resolved values).
         *
         * @throws Failure why there is none
         */
        String token(Ref ref, Map<String, String> raw, Map<String, String> env) {
            Config c = Config.read(ref.id(), raw, env);
            Token t = obtain(c, false);
            String v = ref.idToken() || c.useIdToken() ? t.id() : t.access();
            if (v == null || v.isEmpty()) {
                throw new Failure(tr("http.oauth.noIdToken", c.id()));
            }
            return v;
        }

        Token obtain(Config c, boolean force) {
            if (c.mock()) {
                return new Token(c.text("Token"), c.optional("ID Token"), null, null);
            }
            String key = c.key();
            synchronized (LOCKS.computeIfAbsent(key, k -> new Object())) {
                Token kept = TOKENS.get(key);
                if (!force && kept != null && (kept.fresh(Instant.now()) || !c.acquireAutomatically())) {
                    return kept; // not acquiring automatically: the token acquired by hand, even expired
                }
                if (!force && !c.acquireAutomatically()) {
                    throw new Failure(tr("http.oauth.manual", c.id()));
                }
                if (!force && kept != null && kept.refresh() != null) {
                    try {
                        return keep(key, refresh(c, kept));
                    } catch (Failure refreshFailed) {
                        if (cancelled.getAsBoolean()) {
                            throw refreshFailed;
                        }
                        // the refresh token expired or was revoked: sign in again
                    }
                }
                Token fresh =
                        switch (c.grant()) {
                            case AUTHORIZATION_CODE -> browserSignIn(c, false);
                            case IMPLICIT -> browserSignIn(c, true);
                            case CLIENT_CREDENTIALS -> token(c, form("grant_type", "client_credentials"), true);
                            case PASSWORD -> password(c);
                            case DEVICE -> device(c);
                        };
                return keep(key, fresh);
            }
        }

        private Token password(Config c) {
            String password = c.optional("Password");
            List<String[]> form = form("grant_type", "password", "username", c.text("Username"));
            form.add(new String[] {"password", password == null ? "" : password});
            return token(c, form, true);
        }

        private static Token keep(String key, Token t) {
            if (TOKENS.size() >= MAX_TOKENS && !TOKENS.containsKey(key)) {
                TOKENS.clear();
            }
            TOKENS.put(key, t);
            return t;
        }

        private Token refresh(Config c, Token kept) {
            Token t = token(c, form("grant_type", "refresh_token", "refresh_token", kept.refresh()), false);
            return t.refresh() == null ? new Token(t.access(), t.id(), kept.refresh(), t.expires()) : t;
        }

        // --- the browser flows ---

        private Token browserSignIn(Config c, boolean implicit) {
            URI redirect = OAuthLoopback.redirect(c.id(), c.text("Redirect URL"));
            String state = random(24);
            boolean pkce = !implicit && c.pkce();
            String verifier = pkce ? c.codeVerifier() : null;
            if (pkce && verifier == null) {
                verifier = random(48);
            }
            List<String[]> query = new ArrayList<>();
            query.add(new String[] {"response_type", implicit ? "token" : "code"});
            query.add(new String[] {"client_id", c.text("Client ID")});
            query.add(new String[] {"redirect_uri", redirect.toString()});
            String scope = c.optional("Scope");
            if (scope != null && !scope.isBlank()) {
                query.add(new String[] {"scope", scope});
            }
            query.add(new String[] {"state", state});
            if (verifier != null) {
                boolean plain = c.plainChallenge();
                query.add(new String[] {"code_challenge", plain ? verifier : s256(verifier)});
                query.add(new String[] {"code_challenge_method", plain ? "plain" : "S256"});
            }
            query.addAll(c.custom("Custom Request Parameters", Use.AUTH));
            URI auth = withQuery(c.text("Auth URL"), query);
            Map<String, String> answer;
            try (OAuthLoopback loopback = OAuthLoopback.open(c.id(), redirect)) {
                try {
                    agent.browse(auth);
                } catch (IOException | RuntimeException noBrowser) {
                    throw new Failure(tr("http.oauth.noBrowser", c.id(), auth));
                }
                answer = loopback.await(implicit, signInTimeout, cancelled);
            } finally {
                agent.signInEnded();
            }
            String error = answer.get("error");
            if (error != null) {
                throw new Failure(serverError(c, error, answer.get("error_description")));
            }
            if (!state.equals(answer.get("state"))) {
                throw new Failure(tr("http.oauth.state", c.id()));
            }
            if (implicit) {
                String access = answer.get("access_token");
                if (access == null || access.isEmpty()) {
                    throw new Failure(tr("http.oauth.noToken", c.id(), "access_token"));
                }
                return new Token(access, answer.get("id_token"), null, expiry(answer.get("expires_in")));
            }
            String code = answer.get("code");
            if (code == null || code.isEmpty()) {
                throw new Failure(tr("http.oauth.noToken", c.id(), "code"));
            }
            List<String[]> form =
                    form("grant_type", "authorization_code", "code", code, "redirect_uri", redirect.toString());
            if (verifier != null) {
                form.add(new String[] {"code_verifier", verifier});
            }
            return token(c, form, false);
        }

        // --- the device flow ---

        private Token device(Config c) {
            List<String[]> form = new ArrayList<>();
            String scope = c.optional("Scope");
            if (scope != null && !scope.isBlank()) {
                form.add(new String[] {"scope", scope});
            }
            Reply start = post(c, c.text("Device Auth URL"), form, Use.AUTH);
            if (start.error() != null) {
                throw new Failure(serverError(c, start.error(), start.text("error_description")));
            }
            String deviceCode = start.text("device_code");
            String userCode = start.text("user_code");
            String verification = start.text("verification_uri");
            if (verification == null) {
                verification = start.text("verification_url"); // Google's name for it
            }
            if (deviceCode == null || userCode == null || verification == null) {
                throw new Failure(tr("http.oauth.noToken", c.id(), deviceCode == null ? "device_code" : "user_code"));
            }
            String complete = start.text("verification_uri_complete");
            long interval = number(start.text("interval"), 5);
            long lifetime = number(start.text("expires_in"), 600);
            Instant deadline = Instant.now().plusSeconds(lifetime);
            try {
                URI page = URI.create(verification);
                agent.showDeviceCode(c.id(), userCode, page);
                try {
                    agent.browse(c.flag("Open Complete URI", false) && complete != null ? URI.create(complete) : page);
                } catch (IOException | RuntimeException noBrowser) {
                    // the code is shown with its page: the user opens it
                }
                while (true) {
                    pause(Duration.ofSeconds(interval), deadline, c);
                    List<String[]> poll = form(
                            "grant_type", "urn:ietf:params:oauth:grant-type:device_code", "device_code", deviceCode);
                    Reply r = post(c, c.text("Token URL"), withClientId(c, poll), Use.TOKEN);
                    if ("authorization_pending".equals(r.error())) {
                        continue;
                    }
                    if ("slow_down".equals(r.error())) {
                        interval += 5;
                        continue;
                    }
                    return token(c, r);
                }
            } catch (IllegalArgumentException badUri) {
                throw new Failure(tr("http.oauth.badUrl", c.id(), verification));
            } finally {
                agent.signInEnded();
            }
        }

        /** Waits {@code wait}, giving up at {@code deadline} or when the run is cancelled. */
        private void pause(Duration wait, Instant deadline, Config c) {
            Instant until = Instant.now().plus(wait);
            while (Instant.now().isBefore(until)) {
                if (cancelled.getAsBoolean()) {
                    throw new Failure(HttpClientService.CANCELLED);
                }
                if (Instant.now().isAfter(deadline)) {
                    throw new Failure(tr("http.oauth.deviceExpired", c.id()));
                }
                try {
                    Thread.sleep(Math.min(100, Math.max(1, Duration.between(Instant.now(), until).toMillis())));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new Failure(HttpClientService.CANCELLED);
                }
            }
            if (Instant.now().isAfter(deadline)) {
                throw new Failure(tr("http.oauth.deviceExpired", c.id()));
            }
        }

        // --- the token endpoint ---

        /** POSTs {@code form} (with {@code scope} when {@code withScope}) to the Token URL and reads the token. */
        private Token token(Config c, List<String[]> form, boolean withScope) {
            List<String[]> body = new ArrayList<>(form);
            String scope = c.optional("Scope");
            if (withScope && scope != null && !scope.isBlank()) {
                body.add(new String[] {"scope", scope});
            }
            return token(c, post(c, c.text("Token URL"), withClientId(c, body), Use.TOKEN));
        }

        private Token token(Config c, Reply r) {
            if (r.error() != null) {
                throw new Failure(serverError(c, r.error(), r.text("error_description")));
            }
            String access = r.text("access_token");
            if (access == null || access.isEmpty()) {
                throw new Failure(tr("http.oauth.noToken", c.id(), "access_token"));
            }
            return new Token(access, r.text("id_token"), r.text("refresh_token"), expiry(r.text("expires_in")));
        }

        /** The client's id (and secret) where {@code "Client Credentials"} puts them in the body. */
        private static List<String[]> withClientId(Config c, List<String[]> form) {
            List<String[]> out = new ArrayList<>(form);
            String secret = c.optional("Client Secret");
            boolean basic = c.clientAuth() == ClientAuth.BASIC && secret != null && !secret.isEmpty();
            if (!basic) {
                out.add(new String[] {"client_id", c.text("Client ID")});
            }
            if (c.clientAuth() == ClientAuth.IN_BODY && secret != null && !secret.isEmpty()) {
                out.add(new String[] {"client_secret", secret});
            }
            return out;
        }

        /** A token endpoint's answer: its JSON (or form) members, and its {@code error}. */
        record Reply(int status, Map<String, String> members) {

            @Nullable
            String text(String name) {
                return members.get(name);
            }

            @Nullable
            String error() {
                String e = members.get("error");
                if (e != null) {
                    return e;
                }
                return status >= 400 ? "HTTP " + status : null;
            }
        }

        private Reply post(Config c, String url, List<String[]> form, Use use) {
            URI uri;
            try {
                uri = URI.create(url);
            } catch (IllegalArgumentException bad) {
                throw new Failure(tr("http.oauth.badUrl", c.id(), url));
            }
            List<String[]> body = new ArrayList<>(form);
            body.addAll(c.custom("Custom Request Parameters", use));
            HttpRequest.Builder b;
            try {
                b = HttpRequest.newBuilder(uri)
                        .timeout(TOKEN_TIMEOUT)
                        .header("Content-Type", "application/x-www-form-urlencoded")
                        .header("Accept", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(encode(body)));
            } catch (IllegalArgumentException bad) {
                throw new Failure(tr("http.oauth.badUrl", c.id(), url));
            }
            String secret = c.optional("Client Secret");
            if (c.clientAuth() == ClientAuth.BASIC && secret != null && !secret.isEmpty()) {
                b.setHeader(
                        "Authorization",
                        HttpAuth.basic(
                                URLEncoder.encode(c.text("Client ID"), StandardCharsets.UTF_8),
                                URLEncoder.encode(secret, StandardCharsets.UTF_8)));
            }
            for (String[] h : c.custom("Custom Request Headers", use)) {
                b.setHeader(h[0], h[1]);
            }
            HttpResponse<String> resp = send(c, uri, b.build());
            return new Reply(resp.statusCode(), members(resp.body()));
        }

        private HttpResponse<String> send(Config c, URI uri, HttpRequest request) {
            HttpClient client = network.apply(HttpClient.newBuilder()
                            .connectTimeout(CONNECT_TIMEOUT)
                            .followRedirects(HttpClient.Redirect.NEVER))
                    .build();
            CompletableFuture<HttpResponse<String>> pending =
                    client.sendAsync(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            try {
                while (true) {
                    if (cancelled.getAsBoolean()) {
                        pending.cancel(true);
                        throw new Failure(HttpClientService.CANCELLED);
                    }
                    try {
                        return pending.get(100, TimeUnit.MILLISECONDS);
                    } catch (TimeoutException stillWaiting) {
                        // look at the cancel flag again
                    }
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new Failure(HttpClientService.CANCELLED);
            } catch (ExecutionException failed) {
                Throwable cause = failed.getCause() == null ? failed : failed.getCause();
                String why = HttpErrors.message(cause, uri.toString(), TOKEN_TIMEOUT, CONNECT_TIMEOUT, false);
                if (why == null) {
                    why = cause.getMessage() == null || cause.getMessage().isBlank()
                            ? cause.getClass().getSimpleName()
                            : cause.getMessage();
                }
                throw new Failure(tr("http.oauth.tokenFailed", c.id(), uri, why));
            } finally {
                client.shutdownNow();
            }
        }
    }

    // --- the configuration ----------------------------------------------------------------------------

    /** The grant types, by their names in the file. */
    enum Grant {
        AUTHORIZATION_CODE("Authorization Code"),
        IMPLICIT("Implicit"),
        CLIENT_CREDENTIALS("Client Credentials"),
        PASSWORD("Password"),
        DEVICE("Device Authorization");

        final String label;

        Grant(String label) {
            this.label = label;
        }

        static @Nullable Grant of(@Nullable String s) {
            for (Grant g : values()) {
                if (g.label.equalsIgnoreCase(s == null ? "" : s.strip())) {
                    return g;
                }
            }
            return null;
        }
    }

    /** Where the client's own credentials go in a token request ({@code "Client Credentials"}). */
    enum ClientAuth {
        BASIC,
        IN_BODY,
        NONE
    }

    /** Which requests a custom parameter or header goes in ({@code "Use"}). */
    enum Use {
        EVERYWHERE,
        AUTH,
        TOKEN
    }

    /**
     * One auth configuration: its shape from the environment as written ({@code raw}), its string values resolved
     * ({@code env}), both flattened as {@link HttpEnv#merged} flattens them.
     */
    record Config(String id, JsonNode node, String path, Map<String, String> env, boolean mock, Grant grant) {

        static Config read(String id, Map<String, String> raw, Map<String, String> env) {
            String path = configPath(id);
            String json = raw.get(path);
            JsonNode node = null;
            try {
                node = json == null ? null : MAPPER.readTree(json);
            } catch (JsonProcessingException notJson) {
                node = null;
            }
            if (node == null || !node.isObject()) {
                throw new Failure(tr("http.oauth.unknownConfig", id));
            }
            String type = leaf(env, path, "Type");
            boolean mock = "Mock".equalsIgnoreCase(type == null ? "" : type.strip());
            if (!mock && !"OAuth2".equalsIgnoreCase(type == null ? "" : type.strip())) {
                throw new Failure(tr("http.oauth.badType", id, type == null ? "" : type));
            }
            Grant grant = Grant.AUTHORIZATION_CODE;
            if (!mock) {
                String g = leaf(env, path, "Grant Type");
                grant = Grant.of(g);
                if (grant == null) {
                    throw new Failure(tr("http.oauth.badGrant", id, g == null ? "" : g));
                }
            }
            Config c = new Config(id, node, path, env, mock, grant);
            c.require();
            return c;
        }

        /** Checks that what the grant needs is there. */
        private void require() {
            List<String> needed = new ArrayList<>();
            if (mock) {
                needed.add("Token");
            } else {
                needed.add("Client ID");
                switch (grant) {
                    case AUTHORIZATION_CODE -> needed.addAll(List.of("Auth URL", "Token URL", "Redirect URL"));
                    case IMPLICIT -> needed.addAll(List.of("Auth URL", "Redirect URL"));
                    case CLIENT_CREDENTIALS -> needed.add("Token URL");
                    case PASSWORD -> needed.addAll(List.of("Token URL", "Username"));
                    case DEVICE -> needed.addAll(List.of("Device Auth URL", "Token URL"));
                }
            }
            for (String key : needed) {
                String v = optional(key);
                if (v == null || v.isBlank()) {
                    throw new Failure(tr("http.oauth.missing", id, key));
                }
            }
        }

        /** A required value (checked by {@link #require}). */
        String text(String key) {
            String v = optional(key);
            return v == null ? "" : v.strip();
        }

        @Nullable
        String optional(String key) {
            return leaf(env, path, key);
        }

        boolean flag(String key, boolean otherwise) {
            String v = optional(key);
            return v == null || v.isBlank() ? otherwise : Boolean.parseBoolean(v.strip());
        }

        boolean acquireAutomatically() {
            return flag("Acquire Automatically", true);
        }

        boolean useIdToken() {
            return flag("Use ID Token", false);
        }

        ClientAuth clientAuth() {
            String v = optional("Client Credentials");
            String s = v == null ? "" : v.strip().toLowerCase(Locale.ROOT);
            return switch (s) {
                case "in body" -> ClientAuth.IN_BODY;
                case "none" -> ClientAuth.NONE;
                default -> ClientAuth.BASIC;
            };
        }

        /** {@code "PKCE": true}, or an object with its options. */
        boolean pkce() {
            JsonNode p = node.get("PKCE");
            return p != null && (p.isObject() || flag("PKCE", false));
        }

        boolean plainChallenge() {
            String m = leaf(env, child(path, "PKCE"), "Code Challenge Method");
            return m != null && m.strip().equalsIgnoreCase("plain");
        }

        @Nullable
        String codeVerifier() {
            String v = leaf(env, child(path, "PKCE"), "Code Verifier");
            return v == null || v.isBlank() ? null : v.strip();
        }

        /**
         * The custom parameters or headers ({@code which}) that go in a request of kind {@code use}: a value is a
         * string, an array of them (the name repeated), or {@code {"Value": …, "Use": …}}.
         */
        List<String[]> custom(String which, Use use) {
            JsonNode all = node.get(which);
            List<String[]> out = new ArrayList<>();
            if (all == null || !all.isObject()) {
                return out;
            }
            String base = child(path, which);
            for (Map.Entry<String, JsonNode> e : all.properties()) {
                String name = e.getKey();
                String at = child(base, name);
                JsonNode v = e.getValue();
                Use where = Use.EVERYWHERE;
                if (v.isObject()) {
                    String u = leaf(env, at, "Use");
                    where = switch (u == null ? "" : u.strip().toLowerCase(Locale.ROOT)) {
                        case "in auth request" -> Use.AUTH;
                        case "in token request" -> Use.TOKEN;
                        default -> Use.EVERYWHERE;
                    };
                    at = child(at, "Value");
                    v = v.get("Value");
                    if (v == null) {
                        continue;
                    }
                }
                if (where != Use.EVERYWHERE && where != use) {
                    continue;
                }
                if (v.isArray()) {
                    for (int i = 0; i < v.size(); i++) {
                        String item = env.get(at + "[" + i + "]");
                        if (item != null) {
                            out.add(new String[] {name, item});
                        }
                    }
                } else {
                    String item = env.get(at);
                    if (item != null) {
                        out.add(new String[] {name, item});
                    }
                }
            }
            return out;
        }

        /** What tells two configurations' tokens apart: the id and every resolved value, hashed. */
        String key() {
            StringBuilder sb = new StringBuilder(id).append('\u0000');
            new TreeMap<>(env).forEach((k, v) -> { // sorted: the same configuration, the same key
                if (k.startsWith(path + ".") || k.startsWith(path + "[")) {
                    sb.append(k).append('\u0001').append(v).append('\u0000');
                }
            });
            try {
                byte[] hash = MessageDigest.getInstance("SHA-256").digest(sb.toString().getBytes(StandardCharsets.UTF_8));
                return HexFormat.of().formatHex(hash);
            } catch (NoSuchAlgorithmException impossible) {
                throw new IllegalStateException(impossible);
            }
        }
    }

    /** The flattened name of configuration {@code id}'s object. */
    static String configPath(String id) {
        return child("Security.Auth", id);
    }

    /** The flattened name of member {@code key} of {@code parent}, as {@link HttpEnv} flattens it. */
    static String child(String parent, String key) {
        return key.contains(".") ? parent + "['" + key + "']" : parent + "." + key;
    }

    private static @Nullable String leaf(Map<String, String> env, String parent, String key) {
        return env.get(child(parent, key));
    }

    // --- helpers ----------------------------------------------------------------------------------------

    private static List<String[]> form(String... pairs) {
        List<String[]> out = new ArrayList<>();
        for (int i = 0; i + 1 < pairs.length; i += 2) {
            out.add(new String[] {pairs[i], pairs[i + 1]});
        }
        return out;
    }

    static String encode(List<String[]> pairs) {
        StringBuilder sb = new StringBuilder();
        for (String[] p : pairs) {
            if (!sb.isEmpty()) {
                sb.append('&');
            }
            sb.append(URLEncoder.encode(p[0], StandardCharsets.UTF_8))
                    .append('=')
                    .append(URLEncoder.encode(p[1] == null ? "" : p[1], StandardCharsets.UTF_8));
        }
        return sb.toString();
    }

    static URI withQuery(String url, List<String[]> query) {
        String base = url.strip();
        int hash = base.indexOf('#');
        if (hash >= 0) {
            base = base.substring(0, hash);
        }
        String sep = base.contains("?") ? (base.endsWith("?") || base.endsWith("&") ? "" : "&") : "?";
        try {
            return URI.create(base + sep + encode(query));
        } catch (IllegalArgumentException bad) {
            throw new Failure(tr("http.oauth.badUrl", "", url));
        }
    }

    /** The members of a token endpoint's answer: a JSON object's, or a form-encoded body's (older GitHub). */
    static Map<String, String> members(@Nullable String body) {
        Map<String, String> out = new LinkedHashMap<>();
        if (body == null || body.isBlank()) {
            return out;
        }
        try {
            JsonNode node = MAPPER.readTree(body);
            if (node != null && node.isObject()) {
                node.properties().forEach(e -> {
                    JsonNode v = e.getValue();
                    out.put(e.getKey(), v.isValueNode() ? v.asText() : v.toString());
                });
                return out;
            }
        } catch (JsonProcessingException notJson) {
            // a form-encoded body
        }
        return OAuthLoopback.query(body.strip());
    }

    private static @Nullable Instant expiry(@Nullable String expiresIn) {
        long seconds = number(expiresIn, -1);
        return seconds <= 0 ? null : Instant.now().plusSeconds(seconds);
    }

    private static long number(@Nullable String s, long otherwise) {
        if (s == null || s.isBlank()) {
            return otherwise;
        }
        try {
            return Long.parseLong(s.strip());
        } catch (NumberFormatException notANumber) {
            return otherwise;
        }
    }

    private static String serverError(Config c, String error, @Nullable String description) {
        String what = description == null || description.isBlank() ? error : error + ": " + description;
        return tr("http.oauth.serverError", c.id(), what);
    }

    /** {@code bytes} random bytes, base64url without padding: a state or a PKCE verifier (43+ characters). */
    static String random(int bytes) {
        byte[] b = new byte[bytes];
        RANDOM.nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    /** The PKCE {@code S256} challenge of {@code verifier}. */
    static String s256(String verifier) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }
}
