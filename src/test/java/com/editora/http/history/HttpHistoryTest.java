package com.editora.http.history;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.editora.http.HttpExchange;
import com.editora.http.HttpFile;
import com.editora.http.HttpResult;
import com.editora.http.HttpTests;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class HttpHistoryTest {

    @Test
    void readsAnEditoraVersionOneFileAndSkipsOnlyTheDamagedEntry(@TempDir Path config, @TempDir Path work)
            throws Exception {
        HttpHistory store = new HttpHistory(config);
        Path file = work.resolve("v1.http");
        Files.createDirectories(store.fileFor(file).getParent());
        // The fixture of Editora's HttpResponseHistoryTest.
        Files.writeString(store.fileFor(file),
                "{\"schemaVersion\":1,\"file\":\"x\",\"environment\":\"dev\",\"responses\":["
                        + "{\"at\":3,\"method\":\"GET\",\"url\":\"http://h/1\",\"status\":200,\"body\":\"x\"},"
                        + "{\"at\":2,\"method\":\"GET\",\"url\":\"http://h/bad\",\"status\":\"two hundred\"},"
                        + "{\"at\":1,\"method\":\"GET\",\"url\":\"http://h/3\",\"status\":200,\"body\":\"y\"}]}");
        HttpHistory.Stored back = store.load(file);
        assertEquals("dev", back.environment);
        assertEquals(List.of("http://h/1", "http://h/3"), back.responses.stream().map(HttpHistory.Response::url).toList());
        assertEquals(1, back.skipped);
        assertNull(back.responses.getFirst().sent());

        store.saveMerged(file, back, Set.of());
        String saved = Files.readString(store.fileFor(file));
        assertTrue(saved.contains("\"schemaVersion\":5"), saved);
        assertTrue(Files.exists(store.fileFor(file).resolveSibling(store.fileFor(file).getFileName() + ".corrupt.bak")));
    }

    @Test
    void credentialsAreMaskedWhenReadAndNeverWritten(@TempDir Path config, @TempDir Path work) throws Exception {
        HttpHistory store = new HttpHistory(config);
        Path file = work.resolve("old.http");
        Files.createDirectories(store.fileFor(file).getParent());
        Files.writeString(store.fileFor(file),
                "{\"schemaVersion\":1,\"file\":\"x\",\"responses\":["
                        + "{\"at\":1,\"method\":\"GET\",\"url\":\"http://h/\",\"status\":200,"
                        + "\"requestHeaders\":[{\"name\":\"X-Auth-Key\",\"value\":\"FAKE-REQ-KEY\"}],"
                        + "\"headers\":[{\"name\":\"X-Authorization\",\"value\":\"FAKE-RESP\"}]}]}");
        HttpHistory.Stored back = store.load(file);
        assertEquals(HttpHistory.MASK, back.responses.getFirst().requestHeaders().getFirst().value());
        store.saveMerged(file, back, Set.of());
        String onDisk = Files.readString(store.fileFor(file));
        assertFalse(onDisk.contains("FAKE-REQ-KEY"), onDisk);
        assertFalse(onDisk.contains("FAKE-RESP"), onDisk);
    }

    @Test
    void aFileFromANewerSchemaIsReadButNeverWritten(@TempDir Path config, @TempDir Path work) throws Exception {
        HttpHistory store = new HttpHistory(config);
        Path file = work.resolve("new.http");
        Files.createDirectories(store.fileFor(file).getParent());
        String json = "{\"schemaVersion\":9,\"environment\":\"prod\",\"futureField\":1,\"responses\":["
                + "{\"at\":1,\"method\":\"GET\",\"url\":\"http://h/\",\"status\":200,\"newThing\":true}]}";
        Files.writeString(store.fileFor(file), json);
        HttpHistory.Stored back = store.load(file);
        assertEquals("prod", back.environment);
        assertEquals(1, back.responses.size());
        assertFalse(back.problems.isEmpty());
        assertThrows(HttpHistory.RefusedException.class, () -> store.saveMerged(file, back, Set.of()));
        assertEquals(json, Files.readString(store.fileFor(file)));
    }

    @Test
    void anUnreadableFileIsLeftAlone(@TempDir Path config, @TempDir Path work) throws Exception {
        HttpHistory store = new HttpHistory(config);
        Path file = work.resolve("bad.http");
        Files.createDirectories(store.fileFor(file).getParent());
        Files.writeString(store.fileFor(file), "{not json");
        assertTrue(store.load(file).responses.isEmpty());
        assertThrows(HttpHistory.RefusedException.class, () -> store.saveMerged(file, new HttpHistory.Stored(), Set.of()));
        assertEquals("{not json", Files.readString(store.fileFor(file)));
    }

    @Test
    void twoAppsSavingTheSameFileKeepEachOthersEntries(@TempDir Path config, @TempDir Path work) throws Exception {
        Path file = work.resolve("shared.http");
        HttpHistory editora = new HttpHistory(config);
        HttpHistory arana = new HttpHistory(config);
        ExecutorService pool = Executors.newFixedThreadPool(8);
        CountDownLatch start = new CountDownLatch(1);
        List<Exception> errors = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            int n = i;
            pool.execute(() -> {
                try {
                    start.await();
                    HttpHistory.Stored mine = new HttpHistory.Stored();
                    mine.responses.add(response(1000 + n, "r" + n));
                    (n % 2 == 0 ? editora : arana).saveMerged(file, mine, Set.of());
                } catch (Exception e) {
                    synchronized (errors) {
                        errors.add(e);
                    }
                }
            });
        }
        start.countDown();
        pool.shutdown();
        assertTrue(pool.awaitTermination(20, TimeUnit.SECONDS));
        assertEquals(List.of(), errors);
        assertEquals(8, editora.load(file).responses.size(), "no save dropped another's entry");
    }

    @Test
    void aClearIsNotUndoneByTheOtherApp(@TempDir Path config, @TempDir Path work) throws Exception {
        Path file = work.resolve("c.http");
        HttpHistory store = new HttpHistory(config);
        HttpHistory.Stored first = new HttpHistory.Stored();
        first.responses.add(response(10, "old"));
        store.saveMerged(file, first, Set.of());
        HttpHistory.Stored cleared = new HttpHistory.Stored();
        cleared.clearedAt = 20;
        store.saveMerged(file, cleared, Set.of());
        // The other app still holds "old" and saves it again: it stays gone.
        store.saveMerged(file, first, Set.of());
        assertTrue(store.load(file).responses.isEmpty());
    }

    @Test
    void anExchangeRoundTripsWithSecretsMasked(@TempDir Path config, @TempDir Path work) throws Exception {
        String secret = "s3cr3t-token-value";
        HttpResult result = new HttpResult(200, List.<String[]>of(new String[] {"Content-Type", "application/json"}),
                "{\"echo\":\"" + secret + "\"}", "application/json", 12, 40, null, List.of(),
                ("{\"echo\":\"" + secret + "\"}").getBytes(), false, List.of(), "HTTP/1.1",
                new HttpTests(List.of(new HttpTests.Test("ok", true, "")), List.of(), null));
        HttpExchange.Details details = HttpExchange.Details.NONE.withSecretValues(List.of(secret));
        HttpExchange ex = new HttpExchange("Get", "GET", "http://h/x?t=" + secret,
                List.<String[]>of(new String[] {"Authorization", "Bearer " + secret}, new String[] {"Accept", "*/*"}),
                "", result, details);
        HttpFile.Parsed parsed = HttpFile.parseRequest(
                HttpFile.parse("# @name get\nGET http://h/x?t={{$env.T}}\nAccept: */*\n").getFirst());
        HttpHistory.Response stored = HistoryEntries.toStored(ex, parsed, 0, 100, 112, "dev");

        String json = new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(stored);
        assertFalse(json.contains(secret), json);
        assertEquals("dev", stored.environment());
        assertEquals("http://h/x?t={{$env.T}}", stored.urlTemplate());
        assertEquals(HistoryEntries.fingerprint(parsed), stored.fingerprint());

        HttpHistory store = new HttpHistory(config);
        Path file = work.resolve("x.http");
        HttpHistory.Stored mine = new HttpHistory.Stored();
        mine.environment = "dev";
        mine.responses.add(stored);
        store.saveMerged(file, mine, Set.of());
        HistoryEntries.Restored back = HistoryEntries.fromStored(store.load(file).responses.getFirst());
        assertEquals(200, back.exchange().result().status());
        assertEquals(1, back.exchange().result().tests().passed());
        assertEquals("get", back.name());
        assertEquals(112, back.landedAt());
    }

    private static HttpHistory.Response response(long at, String name) {
        return new HttpHistory.Response(at, name, 0, "GET", "http://h/" + name, List.of(), "", 200, List.of(), "b",
                false, false, "text/plain", 1, 1, null, List.of(), false, "HTTP/1.1", "UTF-8", null, at, null, null,
                null, "");
    }
}
