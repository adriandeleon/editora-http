package com.editora.http;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.jspecify.annotations.Nullable;

import static com.editora.http.support.Messages.tr;

/**
 * GraphQL over HTTP, the way JetBrains writes it: a {@code GRAPHQL <url>} request whose body is the query, optionally
 * followed by a blank line and a JSON object of its variables. It goes out as a {@code POST} of
 * {@code {"query": …, "variables": …}} with {@code Content-Type: application/json} (unless the request sets one).
 * Queries and mutations only: a subscription needs a WebSocket and is refused. Pure, so it is unit-tested.
 */
public final class GraphQl {

    /** The request kind in the file. */
    static final String KIND = "GRAPHQL";

    /** The method it goes out as. */
    static final String WIRE_METHOD = "POST";

    private static final ObjectMapper MAPPER =
            new ObjectMapper().enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    /** A {@code subscription} operation at the start of a line (comments are already gone from the body). */
    private static final Pattern SUBSCRIPTION = Pattern.compile("(?m)^\\s*subscription\\b");

    private GraphQl() {}

    /** Whether {@code method} is a GraphQL request's kind, in any case. */
    public static boolean is(@Nullable String method) {
        return method != null && KIND.equals(method.toUpperCase(Locale.ROOT));
    }

    /** The query and its variables: {@code variables} is a JSON object's text, or null when there are none. */
    public record Split(String query, @Nullable String variables) {}

    /**
     * The query and the variables of a GraphQL body, split exactly as a send splits it (see {@link #split(String,
     * List)}): for a form that shows them apart.
     */
    public static Split split(String text) {
        return split(text, new ArrayList<>());
    }

    /**
     * Splits a GraphQL body into the query and the variables after it: the variables are the lines from the first
     * line that opens with {@code {}, follows a blank line and comes after some query, to the end, when they read as
     * one JSON object. Otherwise the whole text is the query ({@code { user { id } }} is a query, not JSON). A block
     * that looks like variables but is not valid JSON adds a warning to {@code warnings} and stays in the query.
     */
    static Split split(String text, List<String> warnings) {
        String[] lines = text.split("\n", -1);
        boolean queryBefore = false;
        boolean looked = false;
        for (int k = 1; k < lines.length; k++) {
            queryBefore |= !lines[k - 1].isBlank();
            if (!queryBefore || !lines[k - 1].isBlank() || !lines[k].strip().startsWith("{")) {
                continue;
            }
            String candidate = String.join("\n", List.of(lines).subList(k, lines.length));
            try {
                JsonNode node = MAPPER.readTree(candidate);
                if (node instanceof ObjectNode) {
                    String query = String.join("\n", List.of(lines).subList(0, k));
                    return new Split(HttpFile.trimBlankLines(query), HttpFile.trimBlankLines(candidate));
                }
            } catch (JsonProcessingException notJson) {
                looked |= candidate.contains("\"");
            }
        }
        if (looked) {
            warnings.add(tr("http.graphql.warn.variables"));
        }
        return new Split(HttpFile.trimBlankLines(text), null);
    }

    /** The JSON body a GraphQL request sends, or the reason it cannot be sent. */
    record Body(@Nullable String json, @Nullable String problem) {}

    /** The body for the (substituted) GraphQL text {@code text}; see {@link #split}. */
    static Body body(String text, List<String> warnings) {
        Split s = split(text, warnings);
        if (s.query().isBlank()) {
            return new Body(null, tr("http.graphql.noQuery"));
        }
        if (SUBSCRIPTION.matcher(s.query()).find()) {
            return new Body(null, tr("http.graphql.subscription"));
        }
        ObjectNode out = MAPPER.createObjectNode();
        out.put("query", s.query());
        if (s.variables() != null) {
            try {
                out.set("variables", MAPPER.readTree(s.variables()));
            } catch (JsonProcessingException cannotHappen) {
                throw new IllegalStateException(cannotHappen); // split() only returns text that parsed
            }
        }
        try {
            return new Body(MAPPER.writeValueAsString(out), null);
        } catch (JsonProcessingException cannotHappen) {
            throw new IllegalStateException(cannotHappen);
        }
    }
}
