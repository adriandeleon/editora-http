package com.editora.http;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;

import org.junit.jupiter.api.Test;

class HttpLayoutTest {

    @Test
    void findsEveryPartOfARequest() {
        String text = String.join("\n",
                "@host = example.com",          // 0
                "",                             // 1
                "### Create user",              // 2
                "# @no-redirect",               // 3
                "POST https://{{host}}/users",  // 4
                "    ?verbose=1",               // 5
                "Content-Type: application/json", // 6
                "# X-Off: 1",                   // 7
                "",                             // 8
                "{\"name\": \"a\"}",            // 9
                "",                             // 10
                "> {% client.test('ok', () => true) %}", // 11
                ">> ./out.json",                // 12
                "",                             // 13
                "###",                          // 14
                "GET https://example.com",      // 15
                "");                            // 16
        List<HttpLayout.Layout> all = HttpLayout.of(text);
        assertEquals(2, all.size());
        HttpLayout.Layout a = all.get(0);
        assertEquals(2, a.separator());
        assertEquals(3, a.preludeStart());
        assertEquals(4, a.requestLine());
        assertEquals(6, a.urlEnd());
        assertEquals(8, a.headersEnd());
        assertEquals(9, a.bodyStart());
        assertEquals(11, a.bodyEnd());
        assertEquals(11, a.trailerStart());
        assertEquals(12, a.endLine());
        assertEquals(14, a.sectionEnd());
        assertEquals("Create user", a.name());

        HttpLayout.Layout b = all.get(1);
        assertEquals(15, b.requestLine());
        assertEquals(16, b.urlEnd());
        assertEquals(b.bodyStart(), b.bodyEnd());
        assertEquals(16, b.trailerStart());
    }

    @Test
    void aHandlerRightAfterTheHeadersMeansNoBody() {
        String text = "GET https://x\nAccept: */*\n> ./check.js\n";
        HttpLayout.Layout l = HttpLayout.of(text).get(0);
        assertEquals(2, l.headersEnd());
        assertEquals(2, l.bodyStart());
        assertEquals(2, l.bodyEnd());
        assertEquals(2, l.trailerStart());
        assertEquals(-1, l.separator());
    }
}
