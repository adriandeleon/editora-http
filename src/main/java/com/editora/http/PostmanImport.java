package com.editora.http;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.jspecify.annotations.Nullable;

import static com.editora.http.support.Messages.tr;

/**
 * A Postman collection (v2.0 or v2.1) as {@code .http} files: one file per top-level folder (requests outside any
 * folder go in a file named after the collection), a nested folder's name in front of its requests' titles. Postman's
 * {@code {{variables}}} are the same syntax; the collection's variables go to {@code $shared}. Headers switched off
 * stay as {@code # Name: value} lines, the body keeps its mode (raw, form, multipart, a file, GraphQL), and the
 * request's auth, or the nearest folder's or the collection's, becomes its {@code Authorization} header, an API-key
 * header or query parameter, or an OAuth 2.0 auth configuration. Pre-request and test scripts are Postman's own
 * JavaScript API, so they are not carried over (a comment marks each request that had one).
 *
 * <p>A Postman environment file becomes one environment; its secret values go to the private file.
 */
final class PostmanImport {

    private static final Pattern PATH_VAR = Pattern.compile("(?<=/):([A-Za-z_][A-Za-z0-9_]*)");

    private final ApiImport.Envs envs = new ApiImport.Envs();
    private final ApiImport.Files files = new ApiImport.Files();
    private final List<String> warnings = new ArrayList<>();
    private final Set<String> warned = new HashSet<>();
    private int scripted;
    private String header = "";

    static boolean isCollection(ObjectNode doc) {
        String schema = ApiImport.text(doc.get("info"), "schema", "");
        return schema.contains("getpostman.com") || schema.contains("postman") || doc.path("info").has("_postman_id");
    }

    static boolean isEnvironment(ObjectNode doc) {
        return doc.has("values")
                && doc.get("values").isArray()
                && (doc.has("_postman_variable_scope") || doc.has("name"));
    }

    static ApiImport.Result collection(ObjectNode doc) {
        return new PostmanImport().convert(doc);
    }

    static ApiImport.Result environment(ObjectNode doc) {
        var envs = new ApiImport.Envs();
        String name = ApiImport.slug(ApiImport.text(doc, "name", "postman"));
        for (JsonNode v : doc.get("values")) {
            if (v.has("enabled") && !v.get("enabled").asBoolean(true)) {
                continue;
            }
            boolean secret = "secret".equals(ApiImport.text(v, "type", ""));
            envs.put(name, ApiImport.text(v, "key", ""), ApiImport.text(v, "value", ""), secret);
        }
        return new ApiImport.Result(
                "Postman environment", List.of(), envs.publicJson(), envs.privateJson(), 0, List.of());
    }

    private ApiImport.Result convert(ObjectNode doc) {
        String name = ApiImport.text(doc.get("info"), "name", "Postman");
        header = tr("http.import.header", name, "Postman collection").strip();
        JsonNode vars = doc.get("variable");
        if (vars != null && vars.isArray()) {
            for (JsonNode v : vars) {
                if (!v.path("disabled").asBoolean(false)) {
                    envs.put("$shared", ApiImport.text(v, "key", ""), ApiImport.text(v, "value", ""), false);
                }
            }
        }
        JsonNode auth = doc.get("auth");
        JsonNode items = doc.get("item");
        if (items != null && items.isArray()) {
            for (JsonNode item : items) {
                if (item.has("item")) {
                    folder(item, ApiImport.text(item, "name", "folder"), "", auth(item, auth));
                } else {
                    request(files.file(name, header), item, "", auth);
                }
            }
        }
        if (files.requests == 0) {
            files.file(name, header);
        }
        if (scripted > 0) {
            warnings.add(tr("http.import.warn.scripts", scripted));
        }
        return new ApiImport.Result(
                "Postman collection", files.list(), envs.publicJson(), envs.privateJson(), files.requests, warnings);
    }

    /** The auth a node sets, else the one it inherits. */
    private static @Nullable JsonNode auth(JsonNode node, @Nullable JsonNode inherited) {
        JsonNode own = node.get("auth");
        return own == null || own.isNull() || "inherit".equals(ApiImport.text(own, "type", "")) ? inherited : own;
    }

    private void folder(JsonNode folder, String file, String prefix, @Nullable JsonNode auth) {
        for (JsonNode item : folder.path("item")) {
            if (item.has("item")) {
                String sub = prefix + ApiImport.text(item, "name", "folder") + " / ";
                folder(item, file, sub, auth(item, auth));
            } else {
                request(files.file(file, header), item, prefix, auth);
            }
        }
    }

    private void request(StringBuilder out, JsonNode item, String prefix, @Nullable JsonNode inherited) {
        if (files.full()) {
            warnOnce("max", tr("http.import.warn.tooMany", ApiImport.MAX_REQUESTS));
            return;
        }
        files.requests++;
        JsonNode req = item.get("request");
        String method = "GET";
        String url = "";
        List<String[]> headers = new ArrayList<>();
        List<String[]> off = new ArrayList<>(); // switched off: # Name: value, as Arana and Editora write it
        List<String> comments = new ArrayList<>();
        String body = null;
        if (req != null && req.isTextual()) {
            url = req.asText();
            List<String> query = new ArrayList<>();
            authorize(inherited, headers, query);
            if (!query.isEmpty()) {
                url = url + (url.contains("?") ? "&" : "?") + String.join("&", query);
            }
        } else if (req != null) {
            method = ApiImport.text(req, "method", "GET");
            url = url(req.get("url"));
            for (JsonNode h : req.path("header")) {
                String key = ApiImport.text(h, "key", "");
                String value = ApiImport.text(h, "value", "");
                if (h.path("disabled").asBoolean(false)) {
                    off.add(new String[] {"# " + key, value});
                } else if (!key.isBlank()) {
                    headers.add(new String[] {key, value});
                }
            }
            String[] b = body(req.get("body"), headers);
            if (b != null) {
                if (b[0] != null) {
                    method = b[0];
                }
                body = b[1];
            }
            List<String> query = new ArrayList<>();
            authorize(auth(req, inherited), headers, query);
            if (!query.isEmpty()) {
                url = url + (url.contains("?") ? "&" : "?") + String.join("&", query);
            }
        }
        for (JsonNode e : item.path("event")) {
            String listen = ApiImport.text(e, "listen", "");
            if (!e.path("script").path("exec").isEmpty()) {
                scripted++;
                comments.add(tr(
                        listen.equals("test") ? "http.import.postmanTest" : "http.import.postmanPreRequest"));
            }
        }
        String description = item.path("request").isObject()
                ? ApiImport.text(item.get("request"), "description", "")
                : "";
        if (!description.isBlank()) {
            comments.addFirst(description.lines().findFirst().orElse("").strip());
        }
        String title = prefix + ApiImport.text(item, "name", method + " " + url);
        comments.addFirst("@name " + ApiImport.name(ApiImport.text(item, "name", "request")));
        List<String[]> lines = new ArrayList<>(headers);
        lines.addAll(off);
        ApiImport.write(out, title, comments, method, url, lines, body);
    }

    /** A Postman URL: its raw form with {@code :pathVariables} as {@code {{variables}}} (their values to $shared). */
    private String url(@Nullable JsonNode url) {
        if (url == null) {
            return "";
        }
        String raw = url.isTextual() ? url.asText() : ApiImport.text(url, "raw", "");
        if (raw.isBlank() && url.isObject()) {
            raw = rebuild(url);
        }
        if (url.isObject()) {
            for (JsonNode v : url.path("variable")) {
                envs.put("$shared", ApiImport.text(v, "key", ""), ApiImport.text(v, "value", ""), false);
            }
            // Query parameters switched off are left out of the raw form.
            for (JsonNode q : url.path("query")) {
                if (q.path("disabled").asBoolean(false)) {
                    String pair = ApiImport.text(q, "key", "") + "=" + ApiImport.text(q, "value", "");
                    raw = raw.replace("&" + pair, "").replace("?" + pair + "&", "?").replace("?" + pair, "");
                }
            }
        }
        Matcher m = PATH_VAR.matcher(raw);
        return m.replaceAll(r -> "{{" + r.group(1) + "}}");
    }

    private static String rebuild(JsonNode url) {
        StringBuilder sb = new StringBuilder();
        String protocol = ApiImport.text(url, "protocol", "");
        if (!protocol.isEmpty()) {
            sb.append(protocol).append("://");
        }
        List<String> host = new ArrayList<>();
        url.path("host").forEach(h -> host.add(h.asText()));
        sb.append(String.join(".", host));
        String port = ApiImport.text(url, "port", "");
        if (!port.isEmpty()) {
            sb.append(':').append(port);
        }
        url.path("path").forEach(p -> sb.append('/').append(p.isTextual() ? p.asText() : ApiImport.text(p, "value", "")));
        List<String> q = new ArrayList<>();
        url.path("query").forEach(p -> {
            if (!p.path("disabled").asBoolean(false)) {
                q.add(ApiImport.text(p, "key", "") + "=" + ApiImport.text(p, "value", ""));
            }
        });
        if (!q.isEmpty()) {
            sb.append('?').append(String.join("&", q));
        }
        return sb.toString();
    }

    /** The body: {method (GRAPHQL) or null, text}; adds the Content-Type it implies. Null for none. */
    private String @Nullable [] body(@Nullable JsonNode body, List<String[]> headers) {
        if (body == null || body.path("disabled").asBoolean(false)) {
            return null;
        }
        String mode = ApiImport.text(body, "mode", "");
        switch (mode) {
            case "raw" -> {
                String raw = ApiImport.text(body, "raw", "");
                if (raw.isEmpty()) {
                    return null;
                }
                String language = ApiImport.text(body.path("options").path("raw"), "language", "");
                String type = switch (language) {
                    case "json" -> "application/json";
                    case "xml" -> "application/xml";
                    case "html" -> "text/html";
                    case "javascript" -> "application/javascript";
                    default -> null;
                };
                if (type != null) {
                    contentType(headers, type);
                }
                return new String[] {null, raw};
            }
            case "urlencoded" -> {
                List<String> parts = new ArrayList<>();
                for (JsonNode p : body.path("urlencoded")) {
                    if (!p.path("disabled").asBoolean(false)) {
                        parts.add(ApiImport.text(p, "key", "") + "=" + ApiImport.text(p, "value", ""));
                    }
                }
                contentType(headers, "application/x-www-form-urlencoded");
                return new String[] {null, String.join("&", parts)};
            }
            case "formdata" -> {
                StringBuilder sb = new StringBuilder();
                for (JsonNode p : body.path("formdata")) {
                    if (p.path("disabled").asBoolean(false)) {
                        continue;
                    }
                    String key = ApiImport.text(p, "key", "");
                    sb.append("--boundary\n");
                    if ("file".equals(ApiImport.text(p, "type", ""))) {
                        String src = p.path("src").isArray() && p.get("src").size() > 0
                                ? p.get("src").get(0).asText()
                                : ApiImport.text(p, "src", key);
                        String fileName = src.contains("/") ? src.substring(src.lastIndexOf('/') + 1) : src;
                        sb.append("Content-Disposition: form-data; name=\"")
                                .append(key)
                                .append("\"; filename=\"")
                                .append(fileName)
                                .append("\"\n\n< ")
                                .append(src.startsWith("/") || src.startsWith(".") ? src : "./" + src)
                                .append('\n');
                    } else {
                        sb.append("Content-Disposition: form-data; name=\"")
                                .append(key)
                                .append("\"\n\n")
                                .append(ApiImport.text(p, "value", ""))
                                .append('\n');
                    }
                }
                contentType(headers, "multipart/form-data; boundary=boundary");
                return new String[] {null, sb.append("--boundary--").toString()};
            }
            case "file" -> {
                String src = ApiImport.text(body.path("file"), "src", "");
                return src.isBlank() ? null : new String[] {null, "< " + (src.startsWith("/") ? src : "./" + src)};
            }
            case "graphql" -> {
                JsonNode g = body.path("graphql");
                String query = ApiImport.text(g, "query", "");
                String variables = ApiImport.text(g, "variables", "").strip();
                headers.removeIf(h -> h[0].equalsIgnoreCase("Content-Type"));
                return new String[] {"GRAPHQL", variables.isEmpty() ? query : query.stripTrailing() + "\n\n" + variables};
            }
            default -> {
                return null;
            }
        }
    }

    private static void contentType(List<String[]> headers, String type) {
        if (headers.stream().noneMatch(h -> h[0].equalsIgnoreCase("Content-Type"))) {
            headers.add(new String[] {"Content-Type", type});
        }
    }

    /** Postman's {@code [{key, value}]} auth parameters, read as a map. */
    private static String param(JsonNode auth, String type, String key, String otherwise) {
        JsonNode list = auth.get(type);
        if (list != null && list.isArray()) {
            for (JsonNode p : list) {
                if (key.equals(ApiImport.text(p, "key", ""))) {
                    return ApiImport.text(p, "value", otherwise);
                }
            }
        } else if (list != null && list.isObject()) { // v2.0: an object
            return ApiImport.text(list, key, otherwise);
        }
        return otherwise;
    }

    private void authorize(@Nullable JsonNode auth, List<String[]> headers, List<String> query) {
        if (auth == null || headers.stream().anyMatch(h -> h[0].equalsIgnoreCase("Authorization"))) {
            return;
        }
        String type = ApiImport.text(auth, "type", "noauth");
        switch (type) {
            case "noauth" -> {}
            case "bearer" -> headers.add(new String[] {"Authorization", "Bearer " + param(auth, type, "token", "")});
            case "basic" -> headers.add(new String[] {
                "Authorization",
                "Basic " + param(auth, type, "username", "") + " " + param(auth, type, "password", "")
            });
            case "digest" -> headers.add(new String[] {
                "Authorization",
                "Digest " + param(auth, type, "username", "") + " " + param(auth, type, "password", "")
            });
            case "apikey" -> {
                String key = param(auth, type, "key", "X-API-Key");
                String value = param(auth, type, "value", "");
                if ("query".equals(param(auth, type, "in", "header"))) {
                    query.add(key + "=" + value);
                } else {
                    headers.add(new String[] {key, value});
                }
            }
            case "oauth2" -> {
                String id = oauth(auth);
                headers.add(new String[] {
                    "Authorization",
                    id == null ? "Bearer " + param(auth, type, "accessToken", "{{token}}") : "Bearer {{$auth.token(\"" + id + "\")}}"
                });
            }
            default -> warnOnce("auth:" + type, tr("http.import.warn.auth", type));
        }
    }

    /** Postman's OAuth 2.0 settings as an auth configuration in $shared; its id, or null when they name no flow. */
    private @Nullable String oauth(JsonNode auth) {
        String grant = switch (param(auth, "oauth2", "grant_type", "authorization_code")) {
            case "authorization_code", "authorization_code_with_pkce" -> "Authorization Code";
            case "client_credentials" -> "Client Credentials";
            case "password_credentials" -> "Password";
            case "implicit" -> "Implicit";
            default -> null;
        };
        if (grant == null) {
            return null;
        }
        String id = ApiImport.slug(param(auth, "oauth2", "tokenName", "oauth2"));
        ObjectNode c = envs.auth("$shared", id);
        c.put("Type", "OAuth2");
        c.put("Grant Type", grant);
        String[][] keys = {
            {"authUrl", "Auth URL"},
            {"accessTokenUrl", "Token URL"},
            {"redirect_uri", "Redirect URL"},
            {"clientId", "Client ID"},
            {"clientSecret", "Client Secret"},
            {"scope", "Scope"},
            {"username", "Username"},
            {"password", "Password"},
        };
        for (String[] k : keys) {
            String v = param(auth, "oauth2", k[0], "");
            if (!v.isBlank()) {
                c.put(k[1], v);
            }
        }
        if ("authorization_code_with_pkce".equals(param(auth, "oauth2", "grant_type", ""))) {
            c.put("PKCE", true);
        }
        if ("body".equals(param(auth, "oauth2", "client_authentication", "header"))) {
            c.put("Client Credentials", "in body");
        }
        String redirect = c.path("Redirect URL").asText("");
        if ((grant.equals("Authorization Code") || grant.equals("Implicit"))
                && !redirect.toLowerCase(Locale.ROOT).matches("http://(localhost|127\\.0\\.0\\.1|\\[::1]):\\d+.*")) {
            warnOnce("redirect:" + id, tr("http.import.warn.redirect", id, redirect));
        }
        return id;
    }

    private void warnOnce(String key, String warning) {
        if (warned.add(key)) {
            warnings.add(warning);
        }
    }
}
