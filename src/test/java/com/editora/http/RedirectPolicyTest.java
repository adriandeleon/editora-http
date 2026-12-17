package com.editora.http;

import java.net.URI;
import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Which redirects {@link RedirectPolicy} follows, with what method and body, and which headers go along. */
class RedirectPolicyTest {

    private static final URI A = URI.create("http://api.example.com/v1/items");

    private static final List<String[]> HEADERS = List.of(
            new String[] {"Accept", "application/json"},
            new String[] {"User-Agent", "editora"},
            new String[] {"Accept-Encoding", "gzip"},
            new String[] {"Accept-Language", "en"},
            new String[] {"Cache-Control", "no-cache"},
            new String[] {"Pragma", "no-cache"},
            new String[] {"Content-Type", "application/json"},
            new String[] {"X-Api-Key", "secret-1"},
            new String[] {"PRIVATE-TOKEN", "secret-2"},
            new String[] {"X-Auth-Token", "secret-3"},
            new String[] {"Authorization", "Bearer secret-4"},
            new String[] {"Cookie", "session=secret-5"},
            new String[] {"Proxy-Authorization", "Basic secret-6"},
            new String[] {"Host", "api.example.com"},
            new String[] {"Origin", "http://api.example.com"},
            new String[] {"Referer", "http://api.example.com/"},
            new String[] {"x-api-key", "secret-7"});

    private static List<String> names(List<String[]> headers) {
        return headers.stream().map(h -> h[0]).toList();
    }

    @Test
    void aRedirectToAnotherOriginKeepsOnlyTheHeadersThatCarryNoCredential() {
        RedirectPolicy.Hop hop = RedirectPolicy.next(A, "GET", false, HEADERS, 302, "https://cdn.example.net/blob");
        assertNotNull(hop);
        assertEquals(URI.create("https://cdn.example.net/blob"), hop.uri());
        assertEquals(
                List.of("Accept", "User-Agent", "Accept-Encoding", "Accept-Language", "Cache-Control", "Pragma"),
                names(hop.headers()));
        assertEquals(
                List.of(
                        "Content-Type",
                        "X-Api-Key",
                        "PRIVATE-TOKEN",
                        "X-Auth-Token",
                        "Authorization",
                        "Cookie",
                        "Proxy-Authorization",
                        "Host",
                        "Origin",
                        "Referer"),
                hop.dropped(),
                "each dropped name once, as first written");
        assertFalse(hop.dropped().stream().anyMatch(n -> n.contains("secret")), "names only, never values");
    }

    @Test
    void aSameOriginRedirectKeepsEveryHeader() {
        RedirectPolicy.Hop hop = RedirectPolicy.next(A, "GET", false, HEADERS, 302, "/v2/items");
        assertNotNull(hop);
        assertEquals(URI.create("http://api.example.com/v2/items"), hop.uri());
        assertEquals(HEADERS, hop.headers());
        assertTrue(hop.dropped().isEmpty());
        // the scheme's default port written out is still the same origin
        RedirectPolicy.Hop explicitPort =
                RedirectPolicy.next(A, "GET", false, HEADERS, 301, "http://API.example.com:80/x");
        assertNotNull(explicitPort);
        assertEquals(HEADERS, explicitPort.headers());
    }

    @Test
    void anotherPortOrSchemeIsAnotherOrigin() {
        RedirectPolicy.Hop port = RedirectPolicy.next(A, "GET", false, HEADERS, 302, "http://api.example.com:8080/");
        assertNotNull(port);
        assertTrue(port.dropped().contains("X-Api-Key"));
        RedirectPolicy.Hop scheme = RedirectPolicy.next(A, "GET", false, HEADERS, 302, "https://api.example.com/");
        assertNotNull(scheme);
        assertTrue(scheme.dropped().contains("Authorization"), "http to https is followed, but to another origin");
    }

    @Test
    void contentTypeGoesToAnotherOriginOnlyWithTheBody() {
        List<String[]> h = List.of(new String[] {"Content-Type", "text/plain"}, new String[] {"X-Api-Key", "k"});
        RedirectPolicy.Hop kept = RedirectPolicy.next(A, "PUT", true, h, 307, "http://other.example.com/");
        assertNotNull(kept);
        assertTrue(kept.keepBody());
        assertEquals(List.of("Content-Type"), names(kept.headers()));
        assertEquals(List.of("X-Api-Key"), kept.dropped());
        RedirectPolicy.Hop get = RedirectPolicy.next(A, "POST", true, h, 303, "http://other.example.com/");
        assertNotNull(get);
        assertFalse(get.keepBody());
        assertEquals(List.of(), get.headers());
        assertEquals(List.of("Content-Type", "X-Api-Key"), get.dropped());
    }

    @Test
    void theMethodAndBodyFollowTheJdkRules() {
        assertEquals("GET", RedirectPolicy.method(303, "POST"));
        assertEquals("GET", RedirectPolicy.method(303, "PUT"));
        assertEquals("GET", RedirectPolicy.method(301, "POST"));
        assertEquals("GET", RedirectPolicy.method(302, "POST"));
        assertEquals("PUT", RedirectPolicy.method(302, "PUT"));
        assertEquals("POST", RedirectPolicy.method(307, "POST"));
        assertEquals("POST", RedirectPolicy.method(308, "POST"));

        assertBody(true, 307, "POST");
        assertBody(true, 308, "POST");
        assertBody(true, 302, "PUT"); // the method is kept, so is its body (as the JDK)
        assertBody(false, 302, "POST");
        assertBody(false, 303, "POST");
        assertBody(false, 303, "GET");
        // a body already left behind is not sent again
        RedirectPolicy.Hop none = RedirectPolicy.next(A, "GET", false, List.of(), 307, "/next");
        assertNotNull(none);
        assertFalse(none.keepBody());
    }

    private static void assertBody(boolean expected, int status, String method) {
        RedirectPolicy.Hop hop = RedirectPolicy.next(A, method, true, List.of(), status, "/next");
        assertNotNull(hop);
        assertEquals(expected, hop.keepBody(), status + " " + method);
    }

    @Test
    void onlyTheJdkRedirectStatusesAreFollowed() {
        for (int status : new int[] {301, 302, 303, 307, 308}) {
            assertNotNull(RedirectPolicy.next(A, "GET", false, List.of(), status, "/x"), String.valueOf(status));
        }
        for (int status : new int[] {200, 300, 304, 305, 306, 309, 400}) {
            assertNull(RedirectPolicy.next(A, "GET", false, List.of(), status, "/x"), String.valueOf(status));
        }
    }

    @Test
    void httpsIsNeverRedirectedToPlainHttp() {
        URI secure = URI.create("https://api.example.com/");
        assertNull(RedirectPolicy.next(secure, "GET", false, HEADERS, 302, "http://api.example.com/"));
        assertNull(RedirectPolicy.next(secure, "GET", false, HEADERS, 307, "HTTP://elsewhere.example.com/"));
        assertNotNull(RedirectPolicy.next(secure, "GET", false, HEADERS, 302, "https://elsewhere.example.com/"));
        assertNotNull(RedirectPolicy.next(A, "GET", false, HEADERS, 302, "https://api.example.com/"));
        assertNull(RedirectPolicy.next(A, "GET", false, HEADERS, 302, "ftp://files.example.com/"));
        assertNull(RedirectPolicy.next(A, "GET", false, HEADERS, 302, "file:///etc/passwd"));
    }

    @Test
    void aMissingOrUnreadableLocationIsNotFollowed() {
        assertNull(RedirectPolicy.next(A, "GET", false, List.of(), 302, null));
        assertNull(RedirectPolicy.next(A, "GET", false, List.of(), 302, "http://bad host/"));
    }

    @Test
    void aRelativeLocationResolvesAgainstTheCurrentUri() {
        RedirectPolicy.Hop up = RedirectPolicy.next(A, "GET", false, List.of(), 302, "../v2/items?x=1");
        assertNotNull(up);
        assertEquals(URI.create("http://api.example.com/v2/items?x=1"), up.uri());
        RedirectPolicy.Hop protocolRelative =
                RedirectPolicy.next(A, "GET", false, List.<String[]>of(HEADERS.get(7)), 302, "//evil.example.org/");
        assertNotNull(protocolRelative);
        assertEquals(URI.create("http://evil.example.org/"), protocolRelative.uri());
        assertEquals(List.of("X-Api-Key"), protocolRelative.dropped());
    }
}
