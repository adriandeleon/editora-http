package com.editora.http;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.dataformat.yaml.YAMLMapper;
import org.jspecify.annotations.Nullable;

import static com.editora.http.support.Messages.tr;

/**
 * Turns an API description from another tool into {@code .http} files and environment files: an OpenAPI 3.x or
 * Swagger 2.0 document, JSON or YAML ({@link OpenApiImport}), or a Postman collection (v2.0 or v2.1) or Postman
 * environment ({@link PostmanImport}). The requests use {@code {{variables}}}; their values go to the environment
 * files, secrets (tokens, passwords, client secrets, Postman's secret values) to the private one. What cannot be
 * carried over (Postman scripts, an external {@code $ref}) is listed in the warnings. Pure, so it is unit-tested.
 */
public final class ApiImport {

    /** The most requests one import writes: a larger document is cut, with a warning. */
    static final int MAX_REQUESTS = 5_000;

    static final ObjectMapper JSON = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);
    private static final YAMLMapper YAML = new YAMLMapper();

    private ApiImport() {}

    /** One {@code .http} file: its name (with the extension) and its text. */
    public record File(String name, String text) {}

    /**
     * What an import made: the format it read ("OpenAPI 3.0.3", "Postman collection"), the {@code .http} files, the
     * public and private environment files' JSON (null when there is nothing for one), the number of requests, and what
     * could not be carried over.
     */
    public record Result(
            String format,
            List<File> files,
            @Nullable String publicEnv,
            @Nullable String privateEnv,
            int requests,
            List<String> warnings) {}

    /**
     * Reads {@code content} (the text of {@code fileName}) as whichever format it is.
     *
     * @throws IllegalArgumentException with the user's message, when it is none of them or cannot be read
     */
    public static Result read(String fileName, String content) {
        JsonNode root = parse(content);
        if (!(root instanceof ObjectNode doc)) {
            throw new IllegalArgumentException(tr("http.import.unknown", fileName));
        }
        if (doc.has("openapi") || doc.has("swagger")) {
            return OpenApiImport.read(doc);
        }
        if (PostmanImport.isCollection(doc)) {
            return PostmanImport.collection(doc);
        }
        if (PostmanImport.isEnvironment(doc)) {
            return PostmanImport.environment(doc);
        }
        throw new IllegalArgumentException(tr("http.import.unknown", fileName));
    }

    /** {@code content} as JSON, else YAML. */
    static JsonNode parse(String content) {
        String text = HttpEnv.withoutBom(content == null ? "" : content);
        try {
            return JSON.readTree(text);
        } catch (JsonProcessingException notJson) {
            try {
                JsonNode yaml = YAML.readTree(text);
                if (yaml == null || yaml.isMissingNode()) {
                    throw new IllegalArgumentException(tr("http.import.unreadable", notJson.getOriginalMessage()));
                }
                return yaml;
            } catch (JsonProcessingException notYaml) {
                throw new IllegalArgumentException(tr("http.import.unreadable", notYaml.getOriginalMessage()));
            }
        }
    }

    /**
     * {@code imported} env JSON laid over {@code existing}: every environment and variable it adds, nothing already
     * there replaced (the user's values win). Either may be null or blank.
     */
    public static @Nullable String mergeEnv(@Nullable String existing, @Nullable String imported) {
        if (imported == null || imported.isBlank()) {
            return existing;
        }
        ObjectNode out;
        try {
            JsonNode e = existing == null || existing.isBlank() ? null : JSON.readTree(HttpEnv.withoutBom(existing));
            out = e instanceof ObjectNode o ? o : JSON.createObjectNode();
            JsonNode add = JSON.readTree(imported);
            if (add instanceof ObjectNode a) {
                addMissing(out, a);
            }
            return JSON.writeValueAsString(out) + "\n";
        } catch (JsonProcessingException unreadable) {
            throw new IllegalArgumentException(tr("http.import.unreadable", unreadable.getOriginalMessage()));
        }
    }

    private static void addMissing(ObjectNode target, ObjectNode add) {
        add.properties().forEach(e -> {
            JsonNode have = target.get(e.getKey());
            if (have == null) {
                target.set(e.getKey(), e.getValue().deepCopy());
            } else if (have instanceof ObjectNode h && e.getValue() instanceof ObjectNode a) {
                addMissing(h, a);
            }
        });
    }

    // --- building the output ----------------------------------------------------------------------------

    /** The environments an import fills: {@code $shared} and named ones, public and private. */
    static final class Envs {
        final ObjectNode pub = JSON.createObjectNode();
        final ObjectNode priv = JSON.createObjectNode();

        /** Sets {@code name} in environment {@code env} unless it is set already (the first value found wins). */
        void put(String env, String name, String value, boolean secret) {
            ObjectNode e = (secret ? priv : pub).withObject("/" + escapePointer(env));
            if (!e.has(name)) {
                e.put(name, value == null ? "" : value);
            }
        }

        /** The object at {@code env}'s {@code Security.Auth.id}, made if need be. */
        ObjectNode auth(String env, String id) {
            ObjectNode e = pub.withObject("/" + escapePointer(env));
            return e.withObject("/Security").withObject("/Auth").withObject("/" + escapePointer(id));
        }

        @Nullable
        String publicJson() {
            return json(pub);
        }

        @Nullable
        String privateJson() {
            return json(priv);
        }

        private static @Nullable String json(ObjectNode o) {
            if (o.isEmpty()) {
                return null;
            }
            try {
                return JSON.writeValueAsString(o) + "\n";
            } catch (JsonProcessingException cannotHappen) {
                throw new IllegalStateException(cannotHappen);
            }
        }

        private static String escapePointer(String s) {
            return s.replace("~", "~0").replace("/", "~1");
        }
    }

    /** The {@code .http} files an import writes, by name, each a list of request blocks. */
    static final class Files {
        private final Map<String, StringBuilder> files = new LinkedHashMap<>();
        private final Map<String, String> headers = new LinkedHashMap<>();
        int requests;

        /** Starts the file {@code name} (without extension) with a comment line, if it is new. */
        StringBuilder file(String name, String header) {
            String key = slug(name);
            return files.computeIfAbsent(key, k -> {
                headers.put(k, header);
                return new StringBuilder("# ").append(header).append('\n');
            });
        }

        boolean full() {
            return requests >= MAX_REQUESTS;
        }

        List<File> list() {
            List<File> out = new ArrayList<>();
            files.forEach((name, text) -> out.add(new File(name + ".http", text.toString())));
            return out;
        }
    }

    /** One request as it is written: comment lines, the request line, headers, and a body. */
    static void write(
            StringBuilder out,
            String title,
            List<String> comments,
            String method,
            String url,
            List<String[]> headers,
            @Nullable String body) {
        out.append("\n### ").append(oneLine(title)).append('\n');
        for (String c : comments) {
            for (String line : c.split("\n")) {
                out.append("# ").append(line.strip()).append('\n');
            }
        }
        out.append(method.toUpperCase(Locale.ROOT)).append(' ').append(url).append('\n');
        for (String[] h : headers) {
            out.append(h[0]).append(": ").append(oneLine(h[1])).append('\n');
        }
        if (body != null && !body.isEmpty()) {
            out.append('\n').append(body.stripTrailing()).append('\n');
        }
    }

    /** A {@code # @name} value: letters, digits, {@code _} and {@code -}. */
    static String name(String s) {
        String n = s == null ? "" : s.strip().replaceAll("[^A-Za-z0-9_-]+", "_");
        n = n.replaceAll("^_+|_+$", "");
        return n.isEmpty() ? "request" : n;
    }

    /** A file name: lower case, words joined by {@code -}. */
    static String slug(String s) {
        String n = s == null ? "" : s.strip().toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9._-]+", "-");
        n = n.replaceAll("^[-.]+|-+$", "");
        if (n.length() > 60) {
            n = n.substring(0, 60);
        }
        return n.isEmpty() ? "requests" : n;
    }

    static String oneLine(String s) {
        return s == null ? "" : s.replace('\r', ' ').replace('\n', ' ').strip();
    }

    /** {@code node}'s text at {@code field}, or {@code otherwise}. */
    static String text(@Nullable JsonNode node, String field, String otherwise) {
        JsonNode v = node == null ? null : node.get(field);
        return v == null || v.isNull() || v.isContainerNode() ? otherwise : v.asText();
    }

    /** A pretty JSON body. */
    static String pretty(JsonNode node) {
        try {
            return JSON.writeValueAsString(node);
        } catch (JsonProcessingException cannotHappen) {
            return node.toString();
        }
    }
}
