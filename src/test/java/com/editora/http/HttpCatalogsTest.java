package com.editora.http;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import com.editora.http.support.Messages;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;

import org.junit.jupiter.api.Test;

/** Every language the engine offers has a catalog with every engine message: none falls back to English. */
class HttpCatalogsTest {

    @Test
    void everyLanguageHasEveryEngineMessage() throws IOException {
        Set<String> base = keys("/com/editora/http/i18n/messages.properties");
        for (String lang : Messages.available().keySet()) {
            if (lang.equals("en")) {
                continue;
            }
            Set<String> translated = keys("/com/editora/http/i18n/messages_" + lang + ".properties");
            Set<String> missing = new TreeSet<>(base);
            missing.removeAll(translated);
            assertEquals(Set.of(), missing, "messages_" + lang + ".properties lacks engine messages");
        }
    }

    private static Set<String> keys(String resource) throws IOException {
        try (InputStream in = Messages.class.getResourceAsStream(resource)) {
            assertNotNull(in, resource);
            Properties p = new Properties();
            p.load(new InputStreamReader(in, StandardCharsets.UTF_8));
            return p.stringPropertyNames();
        }
    }
}
