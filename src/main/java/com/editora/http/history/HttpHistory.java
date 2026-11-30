package com.editora.http.history;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonSetter;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.jspecify.annotations.Nullable;

/**
 * Editora's HTTP response history, readable and writable by any app: per {@code .http} file, the environment
 * chosen for it and its last {@link #MAX_RESPONSES} responses, in {@code <configDir>/http-history/<hash>.json}.
 *
 * <p>The format, the file naming, the masking of credentials and the merge rules are Editora's
 * ({@code com.editora.config.HttpResponseHistory}, schema {@value #SCHEMA_VERSION}), copied so that Editora and
 * another app (Arana) share one history. What differs is how saving is made safe: Editora merges windows within
 * one process; this class merges across processes, by taking a lock on {@code <hash>.json.lock} and reading the
 * file again before each save, so neither app drops the other's entries.
 *
 * <p>Two refusals keep Editora's data safe: a file written by a newer schema is read but never written, and a
 * file that cannot be read is left as it is rather than replaced.
 */
public final class HttpHistory {

    /** Editora's schema version; versions 1 to 4 differ only by fields added since (absent ⇒ unknown). */
    public static final int SCHEMA_VERSION = 5;

    /** Responses remembered per {@code .http} file (newest first). */
    public static final int MAX_RESPONSES = 10;

    /** The longest body kept, in characters (about 1 MB of text). */
    public static final int MAX_BODY_CHARS = 1024 * 1024;

    /** What a masked header value is replaced with. */
    public static final String MASK = "••••••";

    static final String DIR_NAME = "http-history";

    /** A header as stored ({@code [name, value]} pairs do not serialize readably). */
    public record Header(String name, @Nullable String value) {}

    /** One multipart field as it went out: an inline {@code value}, or a {@code file} (absolute path). */
    public record FormField(
            @Nullable String name,
            @Nullable String value,
            @Nullable String file,
            @Nullable String filename,
            @Nullable String contentType) {}

    /**
     * How a request was sent, beyond its method, URL, headers and body text: the {@code < file} it streamed
     * (absolute path), its multipart fields, the Digest user (the password is never stored), whether redirects
     * were followed, the HTTP version it asked for, and the URL it ended at after redirects.
     */
    public record Sent(
            @Nullable String bodyFile,
            List<FormField> formParts,
            @Nullable String digestUser,
            boolean followRedirects,
            @Nullable String httpVersion,
            @Nullable String finalUrl) {}

    /** One test of a response: its name, whether it passed, and why not. */
    public record TestResult(
            @Nullable String name, boolean passed, @Nullable String message) {}

    /**
     * What a response's {@code @assert} checks and response handlers found: the tests in the order they ran, the
     * handlers' log lines, and the error a handler stopped with (null when none did). Null in an entry that ran none,
     * and in every entry saved before schema 4.
     */
    public record Tests(
            List<TestResult> tests,
            List<String> log,
            @Nullable String error) {}

    /**
     * One remembered exchange: when it ran ({@code at}, epoch millis), the request's {@code name} (its
     * {@code # @name} or {@code ###} title, may be null) and position in the file, the resolved request, and the
     * response. {@code bodyCut} marks a body cut to {@link #MAX_BODY_CHARS}; {@code binary} one that was not kept.
     * {@code protocol} is the version the response came in ({@code HTTP/1.1}), {@code charset} the one its body
     * was decoded with (so the bytes can be rebuilt), and {@code sent} how the request went out — all null in an
     * entry saved by a version before schema 2. {@code landedAt} is when the response arrived (0 before schema 3:
     * {@code at} stands in), which a Clear is compared with; {@code urlTemplate} the request's URL as written
     * ({@code {{…}}} kept) and {@code fingerprint} a digest of its text, by which Run finds it again. {@code tests}
     * are what its checks and handlers found (null when it ran none, and before schema 4). {@code environment} is the
     * environment the request was sent in ({@code ""}: none; null when unknown, and before schema 5).
     */
    public record Response(
            long at,
            @Nullable String name,
            int requestIndex,
            String method,
            String url,
            @Nullable List<Header> requestHeaders,
            String requestBody,
            int status,
            @Nullable List<Header> headers,
            String body,
            boolean bodyCut,
            boolean binary,
            String contentType,
            long elapsedMs,
            long sizeBytes,
            @Nullable String error,
            List<String> warnings,
            boolean truncated,
            @Nullable String protocol,
            @Nullable String charset,
            @Nullable Sent sent,
            long landedAt,
            @Nullable String urlTemplate,
            @Nullable String fingerprint,
            @Nullable Tests tests,
            @Nullable String environment) {

        /** An entry without its environment (as a version-4 file holds them). */
        public Response(
                long at,
                String name,
                int requestIndex,
                String method,
                String url,
                List<Header> requestHeaders,
                String requestBody,
                int status,
                List<Header> headers,
                String body,
                boolean bodyCut,
                boolean binary,
                String contentType,
                long elapsedMs,
                long sizeBytes,
                String error,
                List<String> warnings,
                boolean truncated,
                @Nullable String protocol,
                @Nullable String charset,
                @Nullable Sent sent,
                long landedAt,
                @Nullable String urlTemplate,
                @Nullable String fingerprint,
                @Nullable Tests tests) {
            this(
                    at,
                    name,
                    requestIndex,
                    method,
                    url,
                    requestHeaders,
                    requestBody,
                    status,
                    headers,
                    body,
                    bodyCut,
                    binary,
                    contentType,
                    elapsedMs,
                    sizeBytes,
                    error,
                    warnings,
                    truncated,
                    protocol,
                    charset,
                    sent,
                    landedAt,
                    urlTemplate,
                    fingerprint,
                    tests,
                    null);
        }

        /** An entry without test results (as a version-3 file holds them). */
        public Response(
                long at,
                String name,
                int requestIndex,
                String method,
                String url,
                List<Header> requestHeaders,
                String requestBody,
                int status,
                List<Header> headers,
                String body,
                boolean bodyCut,
                boolean binary,
                String contentType,
                long elapsedMs,
                long sizeBytes,
                String error,
                List<String> warnings,
                boolean truncated,
                String protocol,
                String charset,
                Sent sent,
                long landedAt,
                String urlTemplate,
                String fingerprint) {
            this(
                    at,
                    name,
                    requestIndex,
                    method,
                    url,
                    requestHeaders,
                    requestBody,
                    status,
                    headers,
                    body,
                    bodyCut,
                    binary,
                    contentType,
                    elapsedMs,
                    sizeBytes,
                    error,
                    warnings,
                    truncated,
                    protocol,
                    charset,
                    sent,
                    landedAt,
                    urlTemplate,
                    fingerprint,
                    null);
        }

        /** An entry without the schema-3 fields (as a version-2 file holds them). */
        public Response(
                long at,
                String name,
                int requestIndex,
                String method,
                String url,
                List<Header> requestHeaders,
                String requestBody,
                int status,
                List<Header> headers,
                String body,
                boolean bodyCut,
                boolean binary,
                String contentType,
                long elapsedMs,
                long sizeBytes,
                String error,
                List<String> warnings,
                boolean truncated,
                String protocol,
                String charset,
                Sent sent) {
            this(
                    at,
                    name,
                    requestIndex,
                    method,
                    url,
                    requestHeaders,
                    requestBody,
                    status,
                    headers,
                    body,
                    bodyCut,
                    binary,
                    contentType,
                    elapsedMs,
                    sizeBytes,
                    error,
                    warnings,
                    truncated,
                    protocol,
                    charset,
                    sent,
                    0,
                    null,
                    null,
                    null);
        }

        /** An entry without the schema-2 fields (as a version-1 file holds them). */
        public Response(
                long at,
                String name,
                int requestIndex,
                String method,
                String url,
                List<Header> requestHeaders,
                String requestBody,
                int status,
                List<Header> headers,
                String body,
                boolean bodyCut,
                boolean binary,
                String contentType,
                long elapsedMs,
                long sizeBytes,
                String error,
                List<String> warnings,
                boolean truncated) {
            this(
                    at,
                    name,
                    requestIndex,
                    method,
                    url,
                    requestHeaders,
                    requestBody,
                    status,
                    headers,
                    body,
                    bodyCut,
                    binary,
                    contentType,
                    elapsedMs,
                    sizeBytes,
                    error,
                    warnings,
                    truncated,
                    null,
                    null,
                    null,
                    0,
                    null,
                    null,
                    null);
        }

        /** When this response arrived: {@link #landedAt}, or {@link #at} for an entry saved before schema 3. */
        public long landed() {
            return landedAt > 0 ? landedAt : at;
        }

        /** This entry with {@code other}'s body: a window that dropped a body for memory must not blank it on disk. */
        Response withBodyOf(Response other) {
            return new Response(
                    at,
                    name,
                    requestIndex,
                    method,
                    url,
                    requestHeaders,
                    requestBody,
                    status,
                    headers,
                    other.body,
                    other.bodyCut,
                    binary,
                    contentType,
                    elapsedMs,
                    sizeBytes,
                    error,
                    warnings,
                    truncated,
                    protocol,
                    charset,
                    sent,
                    landedAt,
                    urlTemplate,
                    fingerprint,
                    tests,
                    environment);
        }

        /** This entry with {@code requestHeaders} and {@code headers} masked again by today's rules. */
        Response remasked() {
            return new Response(
                    at,
                    name,
                    requestIndex,
                    method,
                    url,
                    remask(requestHeaders),
                    requestBody,
                    status,
                    remask(headers),
                    body,
                    bodyCut,
                    binary,
                    contentType,
                    elapsedMs,
                    sizeBytes,
                    error,
                    warnings,
                    truncated,
                    protocol,
                    charset,
                    sent,
                    landedAt,
                    urlTemplate,
                    fingerprint,
                    tests,
                    environment);
        }

        private static @Nullable List<Header> remask(@Nullable List<Header> headers) {
            if (headers == null) {
                return null;
            }
            List<Header> out = new ArrayList<>(headers.size());
            for (Header h : headers) {
                out.add(
                        h != null && isCredentialHeader(h.name()) && !MASK.equals(h.value())
                                ? new Header(h.name(), MASK)
                                : h);
            }
            return out;
        }
    }

    /** Serialized form of one history file. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class Stored {
        public int schemaVersion = SCHEMA_VERSION;
        /** The {@code .http} file this history belongs to (for a human looking in the folder). */
        public String file = "";
        /** The environment chosen for the file ({@code ""} = none). */
        public String environment = "";
        /** When the history was last cleared (epoch millis): no entry from before it is kept by any window. */
        public long clearedAt;

        public List<Response> responses = new ArrayList<>();

        /** Entries of the file that could not be read and were left out (not saved). */
        @JsonIgnore
        public int skipped;

        /** Where the file was copied before its unreadable entries go on the next save (not saved); null if none. */
        @JsonIgnore
        public @Nullable Path damagedCopy;

        /** What could not be read as written when this was loaded (not saved); see {@link #load}. */
        @JsonIgnore
        public List<String> problems = new ArrayList<>();

        /**
         * Reads the entries one by one, so one damaged entry (a hand edit, a value of the wrong type) loses only
         * itself instead of the whole history.
         */
        @JsonSetter("responses")
        public void readResponses(JsonNode node) {
            responses = new ArrayList<>();
            skipped = 0;
            if (node == null || node.isNull()) {
                return;
            }
            if (!node.isArray()) {
                skipped = Math.max(1, node.size()); // not a list (a hand edit): nothing in it can be read
                return;
            }
            for (JsonNode entry : node) {
                try {
                    Response r = ENTRY_READER.treeToValue(entry, Response.class);
                    if (r != null) {
                        responses.add(r);
                    }
                } catch (IOException | IllegalArgumentException damaged) {
                    skipped++;
                }
            }
        }
    }


    private static final ObjectMapper ENTRY_READER =
            new ObjectMapper().configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    private final Path dir;
    private final ObjectMapper mapper = new ObjectMapper();

    /** The history kept under {@code configDir} (Editora's config folder, to share Editora's history). */
    public HttpHistory(Path configDir) {
        this.dir = configDir.resolve(DIR_NAME);
    }

    /** Editora's own history: {@code $EDITORA_CONFIG_DIR}, else {@code ~/.editora}. */
    public static HttpHistory editora() {
        return new HttpHistory(editoraConfigDir());
    }

    /** Editora's config folder as a normal (non-{@code --dev}) launch uses it. */
    public static Path editoraConfigDir() {
        String env = System.getenv("EDITORA_CONFIG_DIR");
        if (env != null && !env.isBlank()) {
            return Path.of(env.trim()).toAbsolutePath().normalize();
        }
        return Path.of(System.getProperty("user.home"), ".editora").toAbsolutePath().normalize();
    }

    public Path dir() {
        return dir;
    }

    /** Why a save was not written. */
    public static final class RefusedException extends IOException {
        public RefusedException(String message) {
            super(message);
        }
    }

    /**
     * The stored state of {@code httpFile} (empty when nothing was saved). Blocking. A file from a newer schema is
     * read as far as it can be; one that cannot be read at all comes back empty with a {@link Stored#problems
     * problem}.
     */
    public Stored load(Path httpFile) {
        Path file = fileFor(httpFile);
        Stored stored = read(file);
        Stored clean = new Stored();
        clean.file = stored.file == null ? "" : stored.file;
        clean.environment = stored.environment == null ? "" : stored.environment;
        clean.clearedAt = stored.clearedAt;
        if (stored.responses != null) {
            for (Response r : stored.responses) {
                if (r == null || (clean.clearedAt != 0 && r.landed() < clean.clearedAt)) {
                    continue;
                }
                if (clean.responses.size() == MAX_RESPONSES) {
                    break;
                }
                clean.responses.add(r.remasked());
            }
        }
        clean.skipped = stored.skipped;
        clean.problems = List.copyOf(stored.problems);
        clean.schemaVersion = stored.schemaVersion;
        return clean;
    }

    private Stored read(Path file) {
        if (!Files.isRegularFile(file)) {
            return new Stored();
        }
        try {
            Stored s = mapper.readValue(Files.readAllBytes(file), Stored.class);
            if (s == null) {
                return new Stored();
            }
            if (s.schemaVersion <= 0) {
                s.schemaVersion = 1; // a file from before the version was written
            }
            if (s.schemaVersion > SCHEMA_VERSION) {
                s.problems = List.of("written by a newer version (schema " + s.schemaVersion + "): read only");
            }
            return s;
        } catch (IOException | RuntimeException e) {
            Stored damaged = new Stored();
            damaged.schemaVersion = -1;
            damaged.problems = List.of("unreadable: " + e.getMessage());
            return damaged;
        }
    }

    /**
     * Saves {@code mine} for {@code httpFile}, merged with what is on disk now (see {@link #merge}): under a lock
     * other processes using this class respect, read, merge, then replace the file atomically. Returns what was
     * saved.
     *
     * @throws RefusedException when the file on disk is from a newer schema or cannot be read: it is left alone
     */
    public Stored saveMerged(Path httpFile, Stored mine, Set<String> seen) throws IOException {
        Path file = fileFor(httpFile);
        Files.createDirectories(dir);
        Path lockFile = file.resolveSibling(file.getFileName() + ".lock");
        // A file lock keeps other processes out; within this one, threads wait on the same monitor first (the JVM
        // refuses a second lock on a region it already holds).
        Object inProcess = LOCKS.computeIfAbsent(file.toAbsolutePath().normalize(), k -> new Object());
        synchronized (inProcess) {
            return saveLocked(httpFile, file, lockFile, mine, seen);
        }
    }

    private static final java.util.concurrent.ConcurrentMap<Path, Object> LOCKS = new java.util.concurrent.ConcurrentHashMap<>();

    private Stored saveLocked(Path httpFile, Path file, Path lockFile, Stored mine, Set<String> seen) throws IOException {
        try (FileChannel ch = FileChannel.open(lockFile, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
                FileLock ignored = ch.lock()) {
            Stored base = read(file);
            if (base.schemaVersion > SCHEMA_VERSION) {
                throw new RefusedException(file + " was written by a newer version (schema " + base.schemaVersion + ")");
            }
            if (base.schemaVersion < 0) {
                throw new RefusedException(file + " cannot be read; it is left as it is");
            }
            if (base.skipped > 0) {
                keepDamagedCopy(file); // the entries that could not be read go on this save: keep them, as Editora does
            }
            Stored merged = merge(base, mine, seen);
            merged.file = httpFile.toAbsolutePath().normalize().toString();
            merged.schemaVersion = SCHEMA_VERSION;
            byte[] bytes = mapper.writeValueAsBytes(merged);
            Path tmp = Files.createTempFile(dir, "." + file.getFileName() + ".", ".tmp");
            try {
                Files.write(tmp, bytes);
                try {
                    Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
                } catch (AtomicMoveNotSupportedException e) {
                    Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
                }
            } finally {
                Files.deleteIfExists(tmp);
            }
            return merged;
        }
    }

    /**
     * {@code mine} merged into {@code base}: the newer {@code clearedAt}; {@code mine}'s environment; {@code
     * mine}'s entries, each keeping {@code base}'s body when it was dropped here for memory; then the entries
     * only {@code base} has that {@code seen} does not list; nothing from before {@code clearedAt}; newest first
     * (ties keep their order), at most {@link #MAX_RESPONSES}. Pure.
     */
    static Stored merge(Stored base, Stored mine, Set<String> seen) {
        Stored out = new Stored();
        out.clearedAt = Math.max(base == null ? 0 : base.clearedAt, mine.clearedAt);
        out.environment = mine.environment == null ? "" : mine.environment;
        out.file = mine.file == null ? "" : mine.file;
        Map<String, Response> theirs = new LinkedHashMap<>();
        if (base != null && base.responses != null) {
            for (Response r : base.responses) {
                if (r != null) {
                    theirs.putIfAbsent(entryKey(r), r);
                }
            }
        }
        List<Response> all = new ArrayList<>();
        Set<String> taken = new HashSet<>();
        for (Response r : mine.responses) {
            String key = entryKey(r);
            if (r == null || !taken.add(key)) {
                continue;
            }
            Response other = theirs.get(key);
            boolean dropped = (r.body() == null || r.body().isEmpty()) && !r.binary();
            all.add(
                    dropped
                                    && other != null
                                    && other.body() != null
                                    && !other.body().isEmpty()
                            ? r.withBodyOf(other)
                            : r);
        }
        for (Map.Entry<String, Response> e : theirs.entrySet()) {
            if (!taken.contains(e.getKey()) && (seen == null || !seen.contains(e.getKey()))) {
                taken.add(e.getKey());
                all.add(e.getValue());
            }
        }
        if (out.clearedAt > 0) {
            // By when each response arrived, not when its request started: a run in flight during the Clear (a
            // slow request, a cancelled Run All's finished requests) lands after it and is kept, as it is shown.
            all.removeIf(r -> r.landed() < out.clearedAt);
        }
        all.sort(Comparator.comparingLong(Response::at).reversed()); // stable: a Run All keeps its order
        out.responses = retain(all, MAX_RESPONSES);
        return out;
    }

    /**
     * {@code newestFirst} cut to at most {@code max} entries, keeping each request's newest entry first (its name,
     * else its method and URL), so one long Run All cannot push out every other request's only response; the rest
     * fills by time. The disk-side twin of {@code ui.HttpHistoryRetention}. Pure.
     */
    static List<Response> retain(List<Response> newestFirst, int max) {
        if (newestFirst.size() <= max) {
            return new ArrayList<>(newestFirst);
        }
        Set<Integer> chosen = new LinkedHashSet<>();
        Set<String> requests = new HashSet<>();
        for (int i = 0; i < newestFirst.size() && chosen.size() < max; i++) {
            Response r = newestFirst.get(i);
            if (requests.add(requestKey(r.name(), r.requestIndex(), r.method(), r.url()))) {
                chosen.add(i);
            }
        }
        for (int i = 0; i < newestFirst.size() && chosen.size() < max; i++) {
            chosen.add(i);
        }
        List<Response> out = new ArrayList<>(chosen.size());
        for (int i = 0; i < newestFirst.size(); i++) {
            if (chosen.contains(i)) {
                out.add(newestFirst.get(i));
            }
        }
        return out;
    }

    /**
     * Which request of the file an entry came from, for keeping each request's newest response: its name; else
     * its position and method — an unnamed request whose URL varies ({@code {{id}}}, {@code {{$timestamp}}}) is
     * still one request —; else, with no position known, its method and URL. Shared with {@code
     * ui.HttpHistoryRetention}. Pure.
     */
    public static String requestKey(@Nullable String name, int requestIndex, String method, String url) {
        String m = method == null ? "" : method.toUpperCase(Locale.ROOT);
        if (name != null && !name.isBlank()) {
            return "name:" + name.strip();
        }
        return requestIndex >= 0 ? "index:" + requestIndex + " " + m : "url:" + m + " " + url;
    }

    /**
     * What tells two saved entries apart: when the run was, the request's position, name, method and URL (the
     * entries of one Run All share their time). Pure.
     */
    public static String entryKey(Response r) {
        return entryKey(r.at(), r.requestIndex(), r.name(), r.method(), r.url());
    }

    /** {@link #entryKey(Response)} from its parts. Pure. */
    public static String entryKey(
            long at, int requestIndex, @Nullable String name, String method, @Nullable String url) {
        return at + "\n" + requestIndex + "\n" + name + "\n" + method + "\n" + url;
    }

    /** Copies {@code file} to {@code file.corrupt.bak} (or {@code .corrupt.bak.N}) unless an identical copy exists. */
    static void keepDamagedCopy(Path file) throws IOException {
        byte[] now = Files.readAllBytes(file);
        for (int n = 0; n < 100; n++) {
            Path copy = file.resolveSibling(file.getFileName() + ".corrupt.bak" + (n == 0 ? "" : "." + n));
            if (!Files.exists(copy)) {
                Files.write(copy, now);
                return;
            }
            if (java.util.Arrays.equals(Files.readAllBytes(copy), now)) {
                return;
            }
        }
    }

    /** The history file for {@code httpFile}: a stable hash of its absolute path (Editora's naming). */
    public Path fileFor(Path httpFile) {
        return dir.resolve(key(httpFile) + ".json");
    }

    static String key(Path httpFile) {
        String path = httpFile.toAbsolutePath().normalize().toString();
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(path.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(d, 0, 12);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e); // every JDK has SHA-256
        }
    }

    // --- what is kept ----------------------------------------------------------------------------------

    /**
     * Whether {@code name} carries a credential, so its value must not be written to disk: any header whose name
     * mentions authorization ({@code Proxy-Authorization}, {@code X-Authorization}, {@code
     * X-Forwarded-Authorization}) or a cookie ({@code Cookie2}, {@code Set-Cookie}), {@code Authentication}, {@code
     * X-Auth}, any whose name mentions a token, a secret, a pass(word), a pwd, a session, a credential, a signature,
     * a JWT, an assertion or OIDC data ({@code X-Auth-Token}, {@code X-Session-Id}, {@code X-JWT-Assertion},
     * {@code X-Amzn-Oidc-Data}, …), and any whose name ends in "key" ({@code X-Api-Key},
     * Cloudflare's {@code X-Auth-Key}, Azure's {@code Ocp-Apim-Subscription-Key}, {@code X-Access-Key}) — except
     * an {@code Idempotency-Key}, which is a request id. Masking a harmless header costs a value in the saved
     * history; missing a key leaks it, so the test is broad.
     */
    public static boolean isCredentialHeader(String name) {
        if (name == null) {
            return false;
        }
        String n = name.strip().toLowerCase(Locale.ROOT);
        if (n.endsWith("idempotency-key")) {
            return false;
        }
        return n.contains("authorization") // also X-Authorization, X-Forwarded-Authorization
                || n.equals("authentication")
                || n.contains("cookie") // Cookie, Cookie2, Set-Cookie, Set-Cookie2
                || n.equals("x-auth")
                || n.contains("jwt")
                || n.contains("assertion") // X-JWT-Assertion, X-Goog-IAP-JWT-Assertion
                || n.contains("oidc") // X-Amzn-Oidc-Data (a signed token)
                || n.contains("pass") // X-Pass, password, passwd, passphrase
                || n.contains("pwd")
                || n.contains("token")
                || n.contains("secret")
                || n.contains("session")
                || n.contains("credential")
                || n.contains("signature")
                || n.contains("api-key")
                || n.contains("apikey")
                || n.contains("api_key")
                || n.endsWith("key");
    }

    /** {@code headers} as stored: credential values replaced by {@link #MASK}. */
    public static List<Header> maskedHeaders(List<String[]> headers) {
        List<Header> out = new ArrayList<>();
        if (headers != null) {
            for (String[] h : headers) {
                if (h == null || h.length < 2) {
                    continue;
                }
                out.add(new Header(h[0], isCredentialHeader(h[0]) ? MASK : h[1]));
            }
        }
        return out;
    }

    /** {@code body} cut to {@link #MAX_BODY_CHARS} (null → ""). */
    public static String cappedBody(@Nullable String body) {
        if (body == null) {
            return "";
        }
        return body.length() <= MAX_BODY_CHARS ? body : body.substring(0, MAX_BODY_CHARS);
    }
}
