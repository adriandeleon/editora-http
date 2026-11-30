package com.editora.http.history;

import com.editora.http.HttpExchange;
import com.editora.http.HttpFile;
import com.editora.http.HttpResult;
import com.editora.http.HttpTests;
import com.editora.http.SecretMask;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

import org.jspecify.annotations.Nullable;

/**
 * Between a run's {@link HttpExchange} and its saved form ({@link HttpHistory.Response}), as Editora converts them
 * ({@code com.editora.ui.HttpHistoryEntry}): credential headers masked, the values a run read from
 * {@code $env}/{@code $dotenv} masked everywhere, bodies capped, binary bodies not kept, the Digest password
 * never stored. Pure.
 */
public final class HistoryEntries {

    private HistoryEntries() {}

    /** A saved entry back in memory: the exchange and what the history knows about it. */
    public record Restored(
            HttpExchange exchange,
            @Nullable String name,
            int requestIndex,
            long at,
            long landedAt,
            boolean binaryNotKept,
            boolean bodyCut,
            @Nullable String urlTemplate,
            @Nullable String fingerprint,
            @Nullable String environment) {}

    /**
     * The saved form of a run of {@code request} (request {@code requestIndex} of its file) that started at
     * {@code at} and landed at {@code landedAt}, in {@code environment} ({@code ""}: none).
     */
    public static HttpHistory.Response toStored(
            HttpExchange exchange,
            HttpFile.@Nullable Parsed request,
            int requestIndex,
            long at,
            long landedAt,
            @Nullable String environment) {
        HttpExchange.Details given = exchange.details();
        HttpExchange.Details d = given == null ? HttpExchange.Details.NONE : given;
        List<String> secrets = d.secretValues() == null ? List.of() : d.secretValues();
        String name = request == null || request.name() == null || request.name().isBlank() ? null : request.name().strip();
        HttpResult r = exchange.result();
        boolean binary = r.binary();
        String body = binary ? "" : SecretMask.mask(r.body(), secrets);
        String kept = HttpHistory.cappedBody(body);
        List<HttpHistory.FormField> fields = new ArrayList<>();
        for (HttpExchange.FormPart p : d.formParts()) {
            fields.add(new HttpHistory.FormField(
                    p.name(),
                    p.value() == null ? null : HttpHistory.cappedBody(SecretMask.mask(p.value(), secrets)),
                    p.file(),
                    p.filename(),
                    p.contentType()));
        }
        HttpHistory.Sent sent = new HttpHistory.Sent(
                d.bodyFile(),
                fields,
                d.digestUser(),
                d.followRedirects(),
                d.httpVersion(),
                SecretMask.mask(d.finalUrl(), secrets));
        List<String> warnings = new ArrayList<>();
        for (String w : r.warnings() == null ? List.<String>of() : r.warnings()) {
            warnings.add(SecretMask.mask(w, secrets));
        }
        String url = SecretMask.mask(exchange.url(), secrets);
        return new HttpHistory.Response(
                at,
                name,
                requestIndex,
                exchange.method(),
                url == null ? exchange.url() : url,
                maskValues(HttpHistory.maskedHeaders(exchange.headers()), secrets),
                HttpHistory.cappedBody(SecretMask.mask(exchange.requestBody(), secrets)),
                r.status(),
                maskValues(HttpHistory.maskedHeaders(r.headers()), secrets),
                kept,
                kept.length() < (body == null ? 0 : body.length()),
                binary,
                r.contentType(),
                r.elapsedMs(),
                r.sizeBytes(),
                SecretMask.mask(r.error(), secrets),
                List.copyOf(warnings),
                r.truncated(),
                r.protocol(),
                binary || r.failed() ? null : r.bodyCharset(),
                sent,
                landedAt,
                request == null ? null : request.url(),
                request == null ? null : fingerprint(request),
                storedTests(r.tests(), secrets),
                environment);
    }

    /** An entry rebuilt from its saved form; a binary body comes back empty (the bytes were never saved). */
    public static Restored fromStored(HttpHistory.Response s) {
        List<String[]> reqHeaders = pairs(s.requestHeaders());
        List<String[]> respHeaders = pairs(s.headers());
        String body = s.body() == null ? "" : s.body();
        List<String> warnings = s.warnings() == null ? List.of() : s.warnings();
        HttpResult result = new HttpResult(
                s.status(),
                respHeaders,
                body,
                s.contentType() == null ? "" : s.contentType(),
                s.elapsedMs(),
                s.sizeBytes(),
                s.error(),
                warnings,
                body.getBytes(charset(s.charset())),
                s.truncated(),
                List.of(),
                s.protocol(),
                restoredTests(s.tests()));
        String method = s.method() == null ? "GET" : s.method();
        String url = s.url() == null ? "" : s.url();
        HttpExchange ex = new HttpExchange(
                method + " " + url,
                method,
                url,
                reqHeaders,
                s.requestBody() == null ? "" : s.requestBody(),
                result,
                details(s.sent()));
        return new Restored(
                ex, s.name(), s.requestIndex(), s.at(), s.landed(), s.binary(), s.bodyCut(), s.urlTemplate(),
                s.fingerprint(), s.environment());
    }

    /**
     * A digest of a request's text (method, URL as written, headers, body or body file): how a saved entry is
     * matched to its request again after the file was edited. Editora's {@code HttpRerunTarget.fingerprint}.
     */
    public static String fingerprint(HttpFile.Parsed p) {
        StringBuilder sb = new StringBuilder();
        sb.append(p.method()).append('\n').append(strip(p.url())).append('\n');
        for (String[] h : p.headers()) {
            sb.append(h[0]).append(": ").append(h[1]).append('\n');
        }
        sb.append('\n').append(p.body() == null ? "" : p.body().strip());
        if (p.bodyRef() != null) {
            sb.append("\n<").append(p.bodyRef().substitute() ? "@" : "").append(p.bodyRef().path());
        }
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(sb.toString().getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(d, 0, 12);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    static HttpHistory.@Nullable Tests storedTests(HttpTests tests, List<String> secrets) {
        if (tests == null || tests.isEmpty()) {
            return null;
        }
        List<HttpHistory.TestResult> results = new ArrayList<>();
        for (HttpTests.Test t : tests.tests()) {
            results.add(new HttpHistory.TestResult(
                    SecretMask.mask(t.name(), secrets), t.passed(), SecretMask.mask(t.message(), secrets)));
        }
        List<String> log = new ArrayList<>();
        for (String line : tests.log()) {
            log.add(SecretMask.mask(line, secrets));
        }
        return new HttpHistory.Tests(List.copyOf(results), List.copyOf(log), SecretMask.mask(tests.error(), secrets));
    }

    static HttpTests restoredTests(HttpHistory.@Nullable Tests stored) {
        if (stored == null) {
            return HttpTests.NONE;
        }
        List<HttpTests.Test> tests = new ArrayList<>();
        if (stored.tests() != null) {
            for (HttpHistory.TestResult t : stored.tests()) {
                if (t != null) {
                    tests.add(new HttpTests.Test(
                            t.name() == null ? "" : t.name(), t.passed(), t.message() == null ? "" : t.message()));
                }
            }
        }
        List<String> log = new ArrayList<>();
        if (stored.log() != null) {
            for (String line : stored.log()) {
                if (line != null) {
                    log.add(line);
                }
            }
        }
        return new HttpTests(tests, log, stored.error());
    }

    private static List<HttpHistory.Header> maskValues(List<HttpHistory.Header> headers, List<String> secrets) {
        if (headers == null || secrets == null || secrets.isEmpty()) {
            return headers;
        }
        List<HttpHistory.Header> out = new ArrayList<>(headers.size());
        for (HttpHistory.Header h : headers) {
            out.add(new HttpHistory.Header(h.name(), SecretMask.mask(h.value(), secrets)));
        }
        return out;
    }

    private static Charset charset(@Nullable String name) {
        try {
            return name == null ? StandardCharsets.UTF_8 : Charset.forName(name);
        } catch (RuntimeException unknown) {
            return StandardCharsets.UTF_8;
        }
    }

    private static HttpExchange.Details details(HttpHistory.@Nullable Sent sent) {
        if (sent == null) {
            return HttpExchange.Details.NONE;
        }
        List<HttpExchange.FormPart> parts = new ArrayList<>();
        if (sent.formParts() != null) {
            for (HttpHistory.FormField f : sent.formParts()) {
                if (f != null) {
                    parts.add(new HttpExchange.FormPart(f.name(), f.value(), f.file(), f.filename(), f.contentType()));
                }
            }
        }
        return new HttpExchange.Details(
                sent.bodyFile(), parts, sent.digestUser(), null, sent.followRedirects(), sent.httpVersion(),
                sent.finalUrl(), false);
    }

    private static List<String[]> pairs(@Nullable List<HttpHistory.Header> headers) {
        List<String[]> out = new ArrayList<>();
        if (headers != null) {
            for (HttpHistory.Header h : headers) {
                if (h != null && h.name() != null) {
                    out.add(new String[] {h.name(), h.value() == null ? "" : h.value()});
                }
            }
        }
        return out;
    }

    private static String strip(@Nullable String s) {
        return s == null ? "" : s.strip();
    }
}
