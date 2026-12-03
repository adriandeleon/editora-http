package com.editora.http;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.jspecify.annotations.Nullable;

import static com.editora.http.support.Messages.tr;

/**
 * An OpenAPI 3.x or Swagger 2.0 document as {@code .http} files: one file per tag (the operation's first), one request
 * per operation, titled by its summary and named by its {@code operationId}. The URL starts with {@code {{baseUrl}}}
 * (the first server; each server is also an environment when there are several), path parameters become
 * {@code {{variables}}}, required query and header parameters are written with theirs, and the body is an example built
 * from the schema (its {@code example}, else one made from its types). The security scheme an operation needs becomes
 * its {@code Authorization} header (or API-key header or query parameter), and an OAuth 2.0 scheme becomes an auth
 * configuration in the environment, used through {@code {{$auth.token("scheme")}}}.
 */
final class OpenApiImport {

    private static final JsonNodeFactory NODES = JsonNodeFactory.instance;
    private static final List<String> METHODS = List.of("get", "put", "post", "delete", "options", "head", "patch", "trace");
    private static final Pattern PATH_PARAM = Pattern.compile("\\{([^}/]+)}");
    private static final int MAX_DEPTH = 8;

    private final ObjectNode doc;
    private final boolean swagger;
    private final List<String> warnings = new ArrayList<>();
    private final Set<String> warned = new HashSet<>();
    private final ApiImport.Envs envs = new ApiImport.Envs();
    private final ApiImport.Files files = new ApiImport.Files();

    private OpenApiImport(ObjectNode doc) {
        this.doc = doc;
        this.swagger = doc.has("swagger");
    }

    static ApiImport.Result read(ObjectNode doc) {
        return new OpenApiImport(doc).convert();
    }

    private ApiImport.Result convert() {
        String version = swagger ? ApiImport.text(doc, "swagger", "2.0") : ApiImport.text(doc, "openapi", "3");
        String format = (swagger ? "Swagger " : "OpenAPI ") + version;
        JsonNode info = doc.get("info");
        String title = ApiImport.text(info, "title", "API");
        String header = tr("http.import.header", title + " " + ApiImport.text(info, "version", ""), format).strip();
        servers();
        JsonNode paths = doc.get("paths");
        if (paths != null && paths.isObject()) {
            for (Map.Entry<String, JsonNode> p : paths.properties()) {
                JsonNode item = resolve(p.getValue());
                for (String method : METHODS) {
                    JsonNode op = item.get(method);
                    if (op == null || !op.isObject()) {
                        continue;
                    }
                    if (files.full()) {
                        warnOnce("max", tr("http.import.warn.tooMany", ApiImport.MAX_REQUESTS));
                        break;
                    }
                    String tag = op.has("tags") && op.get("tags").size() > 0
                            ? op.get("tags").get(0).asText()
                            : title;
                    operation(files.file(tag, header), p.getKey(), method, item, op);
                }
            }
        }
        if (files.requests == 0) {
            files.file(title, header);
        }
        return new ApiImport.Result(
                format, files.list(), envs.publicJson(), envs.privateJson(), files.requests, List.copyOf(warnings));
    }

    // --- servers -----------------------------------------------------------------------------------------

    private void servers() {
        List<String[]> found = new ArrayList<>(); // url, name
        if (swagger) {
            String host = ApiImport.text(doc, "host", "localhost");
            String base = ApiImport.text(doc, "basePath", "");
            JsonNode schemes = doc.get("schemes");
            List<String> list = new ArrayList<>();
            if (schemes != null && schemes.isArray()) {
                schemes.forEach(s -> list.add(s.asText()));
            }
            if (list.isEmpty()) {
                list.add("https");
            }
            for (String scheme : list) {
                found.add(new String[] {scheme + "://" + host + (base.equals("/") ? "" : base), scheme});
            }
        } else {
            JsonNode servers = doc.get("servers");
            if (servers != null && servers.isArray()) {
                int i = 0;
                for (JsonNode s : servers) {
                    i++;
                    String url = serverUrl(s);
                    String name = ApiImport.text(s, "description", "");
                    found.add(new String[] {url, name.isBlank() ? "server" + i : name});
                }
            }
            if (found.isEmpty()) {
                found.add(new String[] {"http://localhost", "local"});
            }
        }
        envs.put("$shared", "baseUrl", stripSlash(found.getFirst()[0]), false);
        if (found.size() > 1) {
            for (String[] s : found) {
                envs.put(ApiImport.slug(s[1]), "baseUrl", stripSlash(s[0]), false);
            }
        }
    }

    /** A server's URL with its {@code {variables}} filled with their defaults. */
    private static String serverUrl(JsonNode server) {
        String url = ApiImport.text(server, "url", "/");
        JsonNode vars = server.get("variables");
        if (vars != null && vars.isObject()) {
            for (Map.Entry<String, JsonNode> v : vars.properties()) {
                url = url.replace("{" + v.getKey() + "}", ApiImport.text(v.getValue(), "default", ""));
            }
        }
        return url.startsWith("/") ? "http://localhost" + url : url;
    }

    private static String stripSlash(String url) {
        return url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }

    // --- one operation -----------------------------------------------------------------------------------

    private void operation(StringBuilder out, String path, String method, JsonNode item, JsonNode op) {
        files.requests++;
        List<JsonNode> params = new ArrayList<>();
        for (JsonNode list : new JsonNode[] {item.get("parameters"), op.get("parameters")}) {
            if (list != null && list.isArray()) {
                list.forEach(p -> params.add(resolve(p)));
            }
        }
        Map<String, JsonNode> byName = new LinkedHashMap<>(); // the operation's own override the path's
        for (JsonNode p : params) {
            byName.put(ApiImport.text(p, "in", "") + ":" + ApiImport.text(p, "name", ""), p);
        }

        StringBuilder url = new StringBuilder("{{baseUrl}}");
        Matcher m = PATH_PARAM.matcher(path);
        int last = 0;
        while (m.find()) {
            url.append(path, last, m.start()).append("{{").append(m.group(1)).append("}}");
            JsonNode p = byName.get("path:" + m.group(1));
            envs.put("$shared", m.group(1), p == null ? "" : sample(p), false);
            last = m.end();
        }
        url.append(path.substring(last));

        List<String> query = new ArrayList<>();
        List<String> optional = new ArrayList<>();
        List<String[]> headers = new ArrayList<>();
        List<String[]> form = new ArrayList<>();
        JsonNode bodySchema = null;
        for (JsonNode p : byName.values()) {
            String in = ApiImport.text(p, "in", "");
            String name = ApiImport.text(p, "name", "");
            boolean required = p.path("required").asBoolean(false);
            switch (in) {
                case "query" -> {
                    if (required) {
                        query.add(name + "={{" + name + "}}");
                        envs.put("$shared", name, sample(p), false);
                    } else {
                        optional.add(name);
                    }
                }
                case "header" -> {
                    if (required) {
                        headers.add(new String[] {name, "{{" + name + "}}"});
                        envs.put("$shared", name, sample(p), false);
                    }
                }
                case "body" -> bodySchema = p.get("schema"); // Swagger 2
                case "formData" -> form.add(new String[] {name, sample(p), ApiImport.text(p, "type", "")});
                default -> {}
            }
        }

        // The security this operation needs: its own, else the document's.
        List<String> auth = security(op, headers, query);

        String body = null;
        String contentType = null;
        if (swagger) {
            List<String> consumes = list(op.has("consumes") ? op.get("consumes") : doc.get("consumes"));
            if (bodySchema != null) {
                contentType = consumes.isEmpty() ? "application/json" : consumes.getFirst();
                body = bodyFor(contentType, resolve(bodySchema), null);
            } else if (!form.isEmpty()) {
                boolean multipart = consumes.contains("multipart/form-data")
                        || form.stream().anyMatch(f -> f[2].equals("file"));
                contentType = multipart ? "multipart/form-data; boundary=boundary" : "application/x-www-form-urlencoded";
                body = multipart ? multipart(form) : urlencoded(form);
            }
        } else {
            JsonNode rb = op.get("requestBody");
            if (rb != null) {
                rb = resolve(rb);
                JsonNode content = rb.get("content");
                if (content != null && content.isObject() && content.size() > 0) {
                    String chosen = chooseType(content);
                    JsonNode media = content.get(chosen);
                    contentType = chosen.startsWith("multipart/") ? chosen + "; boundary=boundary" : chosen;
                    body = bodyFor(chosen, media == null ? null : resolve(media.path("schema")), media);
                }
            }
        }
        String accept = accept(op);
        List<String[]> all = new ArrayList<>();
        if (accept != null) {
            all.add(new String[] {"Accept", accept});
        }
        if (contentType != null) {
            all.add(new String[] {"Content-Type", contentType});
        }
        all.addAll(headers);

        String target = url + (query.isEmpty() ? "" : "?" + String.join("&", query));
        List<String> comments = new ArrayList<>();
        String opId = ApiImport.text(op, "operationId", "");
        if (!opId.isBlank()) {
            comments.add("@name " + ApiImport.name(opId));
        }
        String description = ApiImport.text(op, "description", "");
        if (!description.isBlank()) {
            comments.add(description.lines().findFirst().orElse("").strip());
        }
        if (!optional.isEmpty()) {
            comments.add(tr("http.import.optionalQuery", String.join(", ", optional)));
        }
        comments.addAll(auth);
        if (op.path("deprecated").asBoolean(false)) {
            comments.add(tr("http.import.deprecated"));
        }
        String title = ApiImport.text(op, "summary", "");
        if (title.isBlank()) {
            title = opId.isBlank() ? method.toUpperCase(Locale.ROOT) + " " + path : opId;
        }
        ApiImport.write(out, title, comments, method, target, all, body);
    }

    /** Adds the headers or query parameters the operation's security needs; comments to write, if any. */
    private List<String> security(JsonNode op, List<String[]> headers, List<String> query) {
        JsonNode requirements = op.has("security") ? op.get("security") : doc.get("security");
        if (requirements == null || !requirements.isArray() || requirements.isEmpty()) {
            return List.of();
        }
        JsonNode first = requirements.get(0);
        if (first == null || !first.isObject() || first.isEmpty()) {
            return List.of(); // {} = no security needed
        }
        String scheme = first.fieldNames().next();
        JsonNode def = swagger
                ? doc.path("securityDefinitions").get(scheme)
                : doc.path("components").path("securitySchemes").get(scheme);
        if (def == null) {
            return List.of();
        }
        def = resolve(def);
        String type = ApiImport.text(def, "type", "");
        switch (type) {
            case "http", "basic" -> {
                String s = swagger ? "basic" : ApiImport.text(def, "scheme", "").toLowerCase(Locale.ROOT);
                if (s.equals("basic")) {
                    headers.add(new String[] {"Authorization", "Basic {{username}} {{password}}"});
                    envs.put("$shared", "username", "", true);
                    envs.put("$shared", "password", "", true);
                } else if (s.equals("bearer")) {
                    headers.add(new String[] {"Authorization", "Bearer {{token}}"});
                    envs.put("$shared", "token", "", true);
                } else if (s.equals("digest")) {
                    headers.add(new String[] {"Authorization", "Digest {{username}} {{password}}"});
                    envs.put("$shared", "username", "", true);
                    envs.put("$shared", "password", "", true);
                } else {
                    warnOnce("scheme:" + s, tr("http.import.warn.auth", scheme + " (" + s + ")"));
                }
            }
            case "apiKey" -> {
                String name = ApiImport.text(def, "name", "X-API-Key");
                String var = ApiImport.name(scheme);
                envs.put("$shared", var, "", true);
                switch (ApiImport.text(def, "in", "header")) {
                    case "query" -> query.add(name + "={{" + var + "}}");
                    case "cookie" -> headers.add(new String[] {"Cookie", name + "={{" + var + "}}"});
                    default -> headers.add(new String[] {name, "{{" + var + "}}"});
                }
            }
            case "oauth2" -> {
                if (oauth(scheme, def)) {
                    headers.add(new String[] {"Authorization", "Bearer {{$auth.token(\"" + scheme + "\")}}"});
                } else {
                    headers.add(new String[] {"Authorization", "Bearer {{token}}"});
                    envs.put("$shared", "token", "", true);
                }
            }
            default -> {
                warnOnce("type:" + type, tr("http.import.warn.auth", scheme + " (" + type + ")"));
                headers.add(new String[] {"Authorization", "Bearer {{token}}"});
                envs.put("$shared", "token", "", true);
            }
        }
        return List.of();
    }

    /** An OAuth 2.0 scheme as an auth configuration in {@code $shared}; false when no flow could be used. */
    private boolean oauth(String scheme, JsonNode def) {
        String grant = null;
        JsonNode flow = null;
        if (swagger) {
            flow = def;
            grant = switch (ApiImport.text(def, "flow", "")) {
                case "accessCode" -> "Authorization Code";
                case "implicit" -> "Implicit";
                case "password" -> "Password";
                case "application" -> "Client Credentials";
                default -> null;
            };
        } else {
            JsonNode flows = def.get("flows");
            String[][] order = {
                {"authorizationCode", "Authorization Code"},
                {"clientCredentials", "Client Credentials"},
                {"password", "Password"},
                {"implicit", "Implicit"},
            };
            for (String[] o : order) {
                if (flows != null && flows.has(o[0])) {
                    flow = flows.get(o[0]);
                    grant = o[1];
                    break;
                }
            }
        }
        if (grant == null || flow == null) {
            warnOnce("oauth:" + scheme, tr("http.import.warn.auth", scheme + " (oauth2)"));
            return false;
        }
        ObjectNode c = envs.auth("$shared", scheme);
        c.put("Type", "OAuth2");
        c.put("Grant Type", grant);
        String authUrl = ApiImport.text(flow, swagger ? "authorizationUrl" : "authorizationUrl", "");
        String tokenUrl = ApiImport.text(flow, "tokenUrl", "");
        if (!authUrl.isBlank()) {
            c.put("Auth URL", authUrl);
        }
        if (!tokenUrl.isBlank()) {
            c.put("Token URL", tokenUrl);
        }
        if (grant.equals("Authorization Code") || grant.equals("Implicit")) {
            c.put("Redirect URL", "http://127.0.0.1:8080/callback");
        }
        if (grant.equals("Authorization Code")) {
            c.put("PKCE", true);
        }
        c.put("Client ID", "{{clientId}}");
        envs.put("$shared", "clientId", "", true);
        if (!grant.equals("Implicit")) {
            c.put("Client Secret", "{{clientSecret}}");
            envs.put("$shared", "clientSecret", "", true);
        }
        if (grant.equals("Password")) {
            c.put("Username", "{{username}}");
            c.put("Password", "{{password}}");
            envs.put("$shared", "username", "", true);
            envs.put("$shared", "password", "", true);
        }
        JsonNode scopes = flow.get("scopes");
        if (scopes != null && scopes.isObject() && scopes.size() > 0) {
            List<String> names = new ArrayList<>();
            scopes.fieldNames().forEachRemaining(names::add);
            c.put("Scope", String.join(" ", names));
        }
        return true;
    }

    // --- bodies ------------------------------------------------------------------------------------------

    /** The media type to write: JSON first, then a form, then text, XML, anything. */
    private static String chooseType(JsonNode content) {
        List<String> types = new ArrayList<>();
        content.fieldNames().forEachRemaining(types::add);
        for (String t : types) {
            String l = t.toLowerCase(Locale.ROOT);
            if (l.equals("application/json") || l.endsWith("+json")) {
                return t;
            }
        }
        for (String prefer : List.of("application/x-www-form-urlencoded", "multipart/form-data", "text/plain")) {
            if (types.contains(prefer)) {
                return prefer;
            }
        }
        return types.getFirst();
    }

    private @Nullable String bodyFor(String type, @Nullable JsonNode schema, @Nullable JsonNode media) {
        JsonNode example = null;
        if (media != null) {
            if (media.has("example")) {
                example = media.get("example");
            } else if (media.has("examples") && media.get("examples").isObject() && media.get("examples").size() > 0) {
                JsonNode ex = resolve(media.get("examples").elements().next());
                example = ex.get("value");
            }
        }
        if (example == null && schema != null) {
            example = example(schema, 0, new HashSet<>());
        }
        String l = type.toLowerCase(Locale.ROOT);
        if (l.contains("json")) {
            return example == null ? "{}" : ApiImport.pretty(example);
        }
        if (l.startsWith("application/x-www-form-urlencoded") || l.startsWith("multipart/")) {
            List<String[]> fields = new ArrayList<>();
            if (example != null && example.isObject()) {
                example.properties().forEach(e -> fields.add(new String[] {
                    e.getKey(), e.getValue().isValueNode() ? e.getValue().asText() : e.getValue().toString(), ""
                }));
            }
            JsonNode props = schema == null ? null : schema.get("properties");
            if (props != null) {
                for (Map.Entry<String, JsonNode> p : props.properties()) {
                    JsonNode ps = resolve(p.getValue());
                    if ("binary".equals(ApiImport.text(ps, "format", ""))) {
                        fields.removeIf(f -> f[0].equals(p.getKey()));
                        fields.add(new String[] {p.getKey(), "", "file"});
                    }
                }
            }
            return l.startsWith("multipart/") ? multipart(fields) : urlencoded(fields);
        }
        if (example == null) {
            return null;
        }
        return example.isValueNode() ? example.asText() : ApiImport.pretty(example);
    }

    private static String urlencoded(List<String[]> fields) {
        List<String> parts = new ArrayList<>();
        for (String[] f : fields) {
            parts.add(f[0] + "=" + f[1]);
        }
        return String.join("&", parts);
    }

    private static String multipart(List<String[]> fields) {
        StringBuilder sb = new StringBuilder();
        for (String[] f : fields) {
            sb.append("--boundary\n");
            if (f[2].equals("file")) {
                sb.append("Content-Disposition: form-data; name=\"")
                        .append(f[0])
                        .append("\"; filename=\"")
                        .append(f[0])
                        .append("\"\n\n< ./")
                        .append(f[0])
                        .append('\n');
            } else {
                sb.append("Content-Disposition: form-data; name=\"")
                        .append(f[0])
                        .append("\"\n\n")
                        .append(f[1])
                        .append('\n');
            }
        }
        return sb.append("--boundary--").toString();
    }

    /** The Accept header: the first media type of the first successful response. */
    private @Nullable String accept(JsonNode op) {
        if (swagger) {
            List<String> produces = list(op.has("produces") ? op.get("produces") : doc.get("produces"));
            return produces.isEmpty() ? null : produces.getFirst();
        }
        JsonNode responses = op.get("responses");
        if (responses == null || !responses.isObject()) {
            return null;
        }
        for (Map.Entry<String, JsonNode> r : responses.properties()) {
            if (r.getKey().startsWith("2") || r.getKey().equals("default")) {
                JsonNode content = resolve(r.getValue()).get("content");
                if (content != null && content.isObject() && content.size() > 0) {
                    return content.fieldNames().next();
                }
            }
        }
        return null;
    }

    // --- examples ----------------------------------------------------------------------------------------

    /** A parameter's example value as text: its example, default, first enum value, else one by type. */
    private String sample(JsonNode param) {
        JsonNode v = param.has("example") ? param.get("example") : null;
        JsonNode schema = param.has("schema") ? resolve(param.get("schema")) : param;
        if (v == null) {
            v = example(schema, 0, new HashSet<>());
        }
        return v == null || v.isNull() ? "" : v.isValueNode() ? v.asText() : v.toString();
    }

    /** An example value for {@code schema}: its own example, default or enum, else one made from its type. */
    @Nullable
    JsonNode example(@Nullable JsonNode schemaIn, int depth, Set<String> refs) {
        if (schemaIn == null || depth > MAX_DEPTH) {
            return null;
        }
        String ref = ApiImport.text(schemaIn, "$ref", "");
        if (!ref.isEmpty()) {
            if (!refs.add(ref)) {
                return null; // a recursive schema: stop here
            }
            JsonNode out = example(resolve(schemaIn), depth + 1, refs);
            refs.remove(ref);
            return out;
        }
        JsonNode schema = schemaIn;
        for (String k : List.of("example", "default")) {
            if (schema.has(k)) {
                return schema.get(k);
            }
        }
        if (schema.has("examples") && schema.get("examples").isArray() && schema.get("examples").size() > 0) {
            return schema.get("examples").get(0);
        }
        if (schema.has("enum") && schema.get("enum").isArray() && schema.get("enum").size() > 0) {
            return schema.get("enum").get(0);
        }
        if (schema.has("allOf")) {
            ObjectNode merged = NODES.objectNode();
            for (JsonNode part : schema.get("allOf")) {
                JsonNode e = example(part, depth + 1, refs);
                if (e instanceof ObjectNode o) {
                    merged.setAll(o);
                }
            }
            return merged;
        }
        for (String k : List.of("oneOf", "anyOf")) {
            if (schema.has(k) && schema.get(k).isArray() && schema.get(k).size() > 0) {
                return example(schema.get(k).get(0), depth + 1, refs);
            }
        }
        String type = schema.has("type") && schema.get("type").isArray()
                ? schema.get("type").get(0).asText()
                : ApiImport.text(schema, "type", schema.has("properties") ? "object" : "");
        switch (type) {
            case "object" -> {
                ObjectNode o = NODES.objectNode();
                JsonNode props = schema.get("properties");
                if (props != null && props.isObject()) {
                    for (Map.Entry<String, JsonNode> p : props.properties()) {
                        if (resolve(p.getValue()).path("readOnly").asBoolean(false)) {
                            continue; // the server sets it
                        }
                        JsonNode v = example(p.getValue(), depth + 1, refs);
                        o.set(p.getKey(), v == null ? NODES.nullNode() : v);
                    }
                }
                return o;
            }
            case "array" -> {
                ArrayNode a = NODES.arrayNode();
                JsonNode item = example(schema.get("items"), depth + 1, refs);
                if (item != null) {
                    a.add(item);
                }
                return a;
            }
            case "integer" -> {
                return NODES.numberNode(0);
            }
            case "number" -> {
                return NODES.numberNode(0.0);
            }
            case "boolean" -> {
                return NODES.booleanNode(false);
            }
            case "string" -> {
                return NODES.textNode(switch (ApiImport.text(schema, "format", "")) {
                    case "date" -> "2024-01-01";
                    case "date-time" -> "2024-01-01T00:00:00Z";
                    case "email" -> "user@example.com";
                    case "uuid" -> "00000000-0000-0000-0000-000000000000";
                    case "uri", "url" -> "https://example.com";
                    case "binary", "byte" -> "";
                    default -> "string";
                });
            }
            default -> {
                return null;
            }
        }
    }

    // --- references --------------------------------------------------------------------------------------

    /** {@code node} with its local {@code $ref} followed (a few levels), or {@code node} when it has none. */
    JsonNode resolve(@Nullable JsonNode node) {
        JsonNode n = node == null ? NODES.objectNode() : node;
        for (int i = 0; i < 16 && n.has("$ref"); i++) {
            String ref = n.get("$ref").asText();
            if (!ref.startsWith("#/")) {
                warnOnce("ref:" + ref, tr("http.import.warn.ref", ref));
                return NODES.objectNode();
            }
            JsonNode target = doc.at(ref.substring(1).replace("%7B", "{").replace("%7D", "}"));
            if (target == null || target.isMissingNode()) {
                warnOnce("ref:" + ref, tr("http.import.warn.ref", ref));
                return NODES.objectNode();
            }
            n = target;
        }
        return n;
    }

    private static List<String> list(@Nullable JsonNode array) {
        List<String> out = new ArrayList<>();
        if (array != null && array.isArray()) {
            array.forEach(v -> out.add(v.asText()));
        }
        return out;
    }

    private void warnOnce(String key, String warning) {
        if (warned.add(key)) {
            warnings.add(warning);
        }
    }
}
