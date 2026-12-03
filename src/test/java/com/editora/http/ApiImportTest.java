package com.editora.http;

import java.util.List;
import java.util.Map;

import com.editora.http.support.Messages;
import com.fasterxml.jackson.databind.JsonNode;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** OpenAPI, Swagger and Postman documents as .http files and environments, each file parsed back as requests. */
class ApiImportTest {

    @BeforeAll
    static void english() {
        Messages.init("en");
    }

    private static final String PETSTORE = """
            openapi: 3.0.3
            info: {title: Pet Store, version: "1.2"}
            servers:
              - url: https://api.example.com/v1/
                description: Production
              - url: https://{env}.example.com/v1
                description: Staging
                variables: {env: {default: staging}}
            security: [{bearer: []}]
            paths:
              /pets/{petId}:
                parameters:
                  - {name: petId, in: path, required: true, schema: {type: integer, example: 7}}
                get:
                  tags: [pets]
                  operationId: getPet
                  summary: Find a pet
                  parameters:
                    - {name: fields, in: query, schema: {type: string}}
                    - {name: X-Trace, in: header, required: true, schema: {type: string, default: abc}}
                  responses:
                    "200": {description: ok, content: {application/json: {schema: {$ref: '#/components/schemas/Pet'}}}}
                put:
                  tags: [pets]
                  operationId: updatePet
                  security: [{oauth: [write]}]
                  requestBody:
                    content:
                      application/json:
                        schema: {$ref: '#/components/schemas/Pet'}
                  responses: {"204": {description: done}}
              /search:
                get:
                  operationId: search
                  security: [{key: []}]
                  parameters:
                    - {name: q, in: query, required: true, schema: {type: string, example: cats}}
                  responses: {"200": {description: ok}}
              /upload:
                post:
                  tags: [files]
                  security: []
                  requestBody:
                    content:
                      multipart/form-data:
                        schema:
                          type: object
                          properties:
                            note: {type: string}
                            file: {type: string, format: binary}
                  responses: {"201": {description: made}}
            components:
              schemas:
                Pet:
                  type: object
                  properties:
                    id: {type: integer, readOnly: true}
                    name: {type: string, example: Rex}
                    born: {type: string, format: date}
                    tags: {type: array, items: {type: string}}
                    parent: {$ref: '#/components/schemas/Pet'}
              securitySchemes:
                bearer: {type: http, scheme: bearer}
                key: {type: apiKey, in: query, name: api_key}
                oauth:
                  type: oauth2
                  flows:
                    authorizationCode:
                      authorizationUrl: https://auth.example.com/authorize
                      tokenUrl: https://auth.example.com/token
                      scopes: {read: Read, write: Write}
            """;

    private static String file(ApiImport.Result r, String name) {
        return r.files().stream()
                .filter(f -> f.name().equals(name))
                .findFirst()
                .orElseThrow(() -> new AssertionError(name + " not in " + r.files()))
                .text();
    }

    private static JsonNode json(String text) throws Exception {
        return ApiImport.JSON.readTree(text);
    }

    /** Every file parses as the requests it was meant to hold. */
    private static int requests(ApiImport.Result r) {
        int n = 0;
        for (ApiImport.File f : r.files()) {
            for (HttpFile.Request b : HttpFile.parse(f.text())) {
                HttpFile.Parsed p = HttpFile.parseRequest(b);
                assertNull(p.error(), f.name() + ": " + p.error());
                n++;
            }
        }
        return n;
    }

    @Test
    void anOpenApiDocumentBecomesAFilePerTag() throws Exception {
        ApiImport.Result r = ApiImport.read("petstore.yaml", PETSTORE);
        assertEquals("OpenAPI 3.0.3", r.format());
        assertEquals(List.of("pets.http", "pet-store.http", "files.http"), r.files().stream().map(ApiImport.File::name).toList());
        assertEquals(4, r.requests());
        assertEquals(4, requests(r));

        String pets = file(r, "pets.http");
        assertTrue(pets.startsWith("# Imported from Pet Store 1.2 (OpenAPI 3.0.3)\n"), pets);
        assertTrue(pets.contains("""
                ### Find a pet
                # @name getPet
                # Optional query parameters: fields
                GET {{baseUrl}}/pets/{{petId}}
                Accept: application/json
                X-Trace: {{X-Trace}}
                Authorization: Bearer {{token}}
                """), pets);
        assertTrue(pets.contains("PUT {{baseUrl}}/pets/{{petId}}\nContent-Type: application/json\n"
                + "Authorization: Bearer {{$auth.token(\"oauth\")}}\n"), pets);
        assertTrue(pets.contains("\"name\" : \"Rex\""), pets);
        assertTrue(pets.contains("\"born\" : \"2024-01-01\""), pets);
        assertFalse(pets.contains("\"id\""), "a read-only property is the server's");
        assertTrue(pets.contains("\"parent\" : { }") || pets.contains("\"parent\" : null"), "a recursive schema stops");

        assertTrue(file(r, "pet-store.http").contains("GET {{baseUrl}}/search?q={{q}}&api_key={{key}}"));
        String upload = file(r, "files.http");
        assertTrue(upload.contains("Content-Type: multipart/form-data; boundary=boundary"), upload);
        assertTrue(upload.contains("name=\"file\"; filename=\"file\"\n\n< ./file"), upload);
        assertFalse(upload.contains("Authorization"), "security: [] needs none");

        JsonNode pub = json(r.publicEnv());
        assertEquals("https://api.example.com/v1", pub.at("/$shared/baseUrl").asText());
        assertEquals("https://staging.example.com/v1", pub.at("/staging/baseUrl").asText());
        assertEquals("7", pub.at("/$shared/petId").asText());
        assertEquals("cats", pub.at("/$shared/q").asText());
        assertEquals("abc", pub.at("/$shared/X-Trace").asText());
        JsonNode oauth = pub.at("/$shared/Security/Auth/oauth");
        assertEquals("Authorization Code", oauth.get("Grant Type").asText());
        assertEquals("https://auth.example.com/token", oauth.get("Token URL").asText());
        assertEquals("read write", oauth.get("Scope").asText());
        assertTrue(oauth.get("PKCE").asBoolean());
        JsonNode priv = json(r.privateEnv());
        assertTrue(priv.at("/$shared").has("token"));
        assertTrue(priv.at("/$shared").has("clientSecret"));
        assertTrue(priv.at("/$shared").has("key"));
        assertTrue(r.warnings().isEmpty(), r.warnings().toString());

        // The OAuth configuration reads as the engine reads one.
        Map<String, String> env = HttpEnv.merged(r.publicEnv(), r.privateEnv(), "staging");
        assertEquals(List.of("oauth"), OAuth2.configIds(Map.of("Security.Auth", env.get("Security.Auth"))));
    }

    @Test
    void aSwaggerDocumentIsReadToo() throws Exception {
        String swagger = """
                {"swagger": "2.0", "info": {"title": "Old", "version": "1"},
                 "host": "old.example.com", "basePath": "/api", "schemes": ["https"],
                 "produces": ["application/json"],
                 "securityDefinitions": {"basic": {"type": "basic"},
                   "oa": {"type": "oauth2", "flow": "application", "tokenUrl": "https://old.example.com/token"}},
                 "security": [{"basic": []}],
                 "paths": {
                   "/items": {"post": {"summary": "Add", "parameters": [
                     {"in": "body", "name": "item", "schema": {"type": "object", "properties": {"n": {"type": "integer"}}}}]}},
                   "/files": {"post": {"summary": "Up", "security": [{"oa": []}], "consumes": ["multipart/form-data"],
                     "parameters": [{"in": "formData", "name": "f", "type": "file"}]}}}}
                """;
        ApiImport.Result r = ApiImport.read("old.json", swagger);
        assertEquals("Swagger 2.0", r.format());
        String text = file(r, "old.http");
        assertTrue(text.contains("POST {{baseUrl}}/items\nAccept: application/json\nContent-Type: application/json\n"
                + "Authorization: Basic {{username}} {{password}}\n\n{\n  \"n\" : 0\n}"), text);
        assertTrue(text.contains("Authorization: Bearer {{$auth.token(\"oa\")}}"), text);
        assertTrue(text.contains("< ./f"), text);
        assertEquals("https://old.example.com/api", json(r.publicEnv()).at("/$shared/baseUrl").asText());
        assertEquals(
                "Client Credentials",
                json(r.publicEnv()).at("/$shared/Security/Auth/oa/Grant Type").asText());
        assertEquals(2, requests(r));
    }

    @Test
    void anExternalReferenceIsAWarning() {
        ApiImport.Result r = ApiImport.read("x.json", """
                {"openapi": "3.1.0", "info": {"title": "X"}, "paths": {"/a": {"post": {
                  "requestBody": {"content": {"application/json": {"schema": {"$ref": "other.json#/Thing"}}}}}}}}
                """);
        assertEquals(1, r.warnings().size());
        assertTrue(r.warnings().getFirst().contains("other.json#/Thing"));
    }

    private static final String POSTMAN = """
            {"info": {"name": "Shop API", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
             "variable": [{"key": "host", "value": "https://shop.example.com"}],
             "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "{{token}}"}]},
             "item": [
               {"name": "Ping", "request": "{{host}}/ping"},
               {"name": "Orders", "item": [
                 {"name": "List", "request": {"method": "GET",
                   "header": [{"key": "Accept", "value": "application/json"},
                              {"key": "X-Debug", "value": "1", "disabled": true}],
                   "url": {"raw": "{{host}}/orders?page=1&draft=true",
                           "query": [{"key": "page", "value": "1"}, {"key": "draft", "value": "true", "disabled": true}]}},
                  "event": [{"listen": "test", "script": {"exec": ["pm.test('ok', () => {})"]}}]},
                 {"name": "Archive", "item": [
                   {"name": "One", "request": {"method": "GET", "url": {"raw": "{{host}}/orders/:id",
                     "variable": [{"key": "id", "value": "42"}]}, "auth": {"type": "noauth"}}}]},
                 {"name": "Create", "request": {"method": "POST", "url": "{{host}}/orders",
                   "body": {"mode": "raw", "raw": "{\\"sku\\": 1}", "options": {"raw": {"language": "json"}}}}},
                 {"name": "Login", "request": {"method": "POST", "url": "{{host}}/login",
                   "body": {"mode": "urlencoded", "urlencoded": [{"key": "u", "value": "ann"}, {"key": "p", "value": "x"}]},
                   "auth": {"type": "apikey", "apikey": [{"key": "key", "value": "k"}, {"key": "value", "value": "{{apiKey}}"},
                     {"key": "in", "value": "query"}]}}},
                 {"name": "Upload", "request": {"method": "POST", "url": "{{host}}/upload",
                   "body": {"mode": "formdata", "formdata": [{"key": "note", "value": "hi", "type": "text"},
                     {"key": "file", "type": "file", "src": "/tmp/a.png"}]}}},
                 {"name": "Graph", "request": {"method": "POST", "url": "{{host}}/graphql",
                   "body": {"mode": "graphql", "graphql": {"query": "query { orders { id } }", "variables": "{\\"n\\": 1}"}}}},
                 {"name": "Secure", "request": {"method": "GET", "url": "{{host}}/me",
                   "auth": {"type": "oauth2", "oauth2": [{"key": "grant_type", "value": "client_credentials"},
                     {"key": "accessTokenUrl", "value": "https://auth.example.com/token"},
                     {"key": "clientId", "value": "{{clientId}}"}, {"key": "tokenName", "value": "Shop Token"}]}}}
               ]}
             ]}
            """;

    @Test
    void aPostmanCollectionBecomesAFilePerFolder() throws Exception {
        ApiImport.Result r = ApiImport.read("shop.postman_collection.json", POSTMAN);
        assertEquals("Postman collection", r.format());
        assertEquals(List.of("shop-api.http", "orders.http"), r.files().stream().map(ApiImport.File::name).toList());
        assertEquals(8, r.requests());
        assertEquals(8, requests(r));
        assertTrue(file(r, "shop-api.http").contains("GET {{host}}/ping\nAuthorization: Bearer {{token}}\n"));

        String orders = file(r, "orders.http");
        assertTrue(orders.contains("""
                ### List
                # @name List
                # A Postman test script was not imported
                GET {{host}}/orders?page=1
                Accept: application/json
                Authorization: Bearer {{token}}
                # X-Debug: 1
                """), orders);
        assertTrue(orders.contains("### Archive / One\n# @name One\nGET {{host}}/orders/{{id}}\n\n"), orders);
        assertTrue(orders.contains("Content-Type: application/json\nAuthorization: Bearer {{token}}\n\n{\"sku\": 1}"), orders);
        assertTrue(orders.contains("POST {{host}}/login?k={{apiKey}}\nContent-Type: application/x-www-form-urlencoded\n\nu=ann&p=x"),
                orders);
        assertTrue(orders.contains("filename=\"a.png\"\n\n< /tmp/a.png"), orders);
        assertTrue(orders.contains("GRAPHQL {{host}}/graphql\nAuthorization: Bearer {{token}}\n\nquery { orders { id } }\n\n{\"n\": 1}"),
                orders);
        assertTrue(orders.contains("Authorization: Bearer {{$auth.token(\"shop-token\")}}"), orders);

        JsonNode pub = json(r.publicEnv());
        assertEquals("https://shop.example.com", pub.at("/$shared/host").asText());
        assertEquals("42", pub.at("/$shared/id").asText());
        assertEquals("Client Credentials", pub.at("/$shared/Security/Auth/shop-token/Grant Type").asText());
        assertEquals(List.of("1 Postman scripts were not imported: they use the Postman JavaScript API."), r.warnings());
    }

    @Test
    void aPostmanEnvironmentBecomesAnEnvironment() throws Exception {
        ApiImport.Result r = ApiImport.read("dev.postman_environment.json", """
                {"name": "Dev Box", "_postman_variable_scope": "environment", "values": [
                  {"key": "host", "value": "http://localhost:3000", "enabled": true},
                  {"key": "token", "value": "s3cret", "type": "secret", "enabled": true},
                  {"key": "old", "value": "x", "enabled": false}]}
                """);
        assertTrue(r.files().isEmpty());
        assertEquals("http://localhost:3000", json(r.publicEnv()).at("/dev-box/host").asText());
        assertEquals("s3cret", json(r.privateEnv()).at("/dev-box/token").asText());
        assertFalse(json(r.publicEnv()).at("/dev-box").has("old"));
    }

    @Test
    void importedEnvironmentsNeverReplaceWhatIsThere() throws Exception {
        String merged = ApiImport.mergeEnv(
                "{\"dev\": {\"host\": \"mine\"}}",
                "{\"dev\": {\"host\": \"theirs\", \"port\": \"1\"}, \"prod\": {\"host\": \"p\"}}");
        JsonNode m = json(merged);
        assertEquals("mine", m.at("/dev/host").asText());
        assertEquals("1", m.at("/dev/port").asText());
        assertEquals("p", m.at("/prod/host").asText());
        assertEquals("{}", ApiImport.mergeEnv("{}", null));
    }

    @Test
    void anythingElseIsRefusedWithAReason() {
        IllegalArgumentException e =
                assertThrows(IllegalArgumentException.class, () -> ApiImport.read("a.json", "{\"hello\": 1}"));
        assertTrue(e.getMessage().contains("a.json"));
        assertThrows(IllegalArgumentException.class, () -> ApiImport.read("a.yaml", "a: [b\n  c: {"));
        assertThrows(IllegalArgumentException.class, () -> ApiImport.read("a.txt", "just text"));
    }

    @Test
    void namesAndSlugsAreSafe() {
        assertEquals("get_pet_by_id", ApiImport.name("get pet/by id"));
        assertEquals("request", ApiImport.name("!!"));
        assertEquals("my-api-v2", ApiImport.slug("My API (v2)"));
        assertEquals("requests", ApiImport.slug("///"));
    }
}
