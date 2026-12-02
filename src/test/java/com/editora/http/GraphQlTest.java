package com.editora.http;

import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class GraphQlTest {

    private final List<String> warnings = new ArrayList<>();

    @Test
    void theKindIsGraphqlInAnyCase() {
        assertTrue(GraphQl.is("GRAPHQL"));
        assertTrue(GraphQl.is("graphql"));
        assertFalse(GraphQl.is("POST"));
        assertFalse(GraphQl.is(null));
    }

    @Test
    void aJsonObjectAfterABlankLineIsTheVariables() {
        GraphQl.Split s =
                GraphQl.split("query Q($id: ID!) {\n  user(id: $id) { name }\n}\n\n{\n  \"id\": 1\n}\n", warnings);
        assertEquals("query Q($id: ID!) {\n  user(id: $id) { name }\n}", s.query());
        assertEquals("{\n  \"id\": 1\n}", s.variables());
        assertTrue(warnings.isEmpty());
    }

    @Test
    void theFormSplitIsTheSendSplit() {
        GraphQl.Split s = GraphQl.split("query { a }\n\n{\"x\": 1}");
        assertEquals("query { a }", s.query());
        assertEquals("{\"x\": 1}", s.variables());
        assertNull(GraphQl.split("query { a }\n\n{\"x\": }").variables(), "broken variables stay in the query");
    }

    @Test
    void variablesMayHoldBlankLines() {
        GraphQl.Split s = GraphQl.split("query { a }\n\n{\n  \"x\": 1,\n\n  \"y\": {\"z\": 2}\n}", warnings);
        assertEquals("query { a }", s.query());
        assertEquals("{\n  \"x\": 1,\n\n  \"y\": {\"z\": 2}\n}", s.variables());
    }

    @Test
    void aShorthandQueryIsNotMistakenForVariables() {
        GraphQl.Split s = GraphQl.split("{\n  users { id }\n}", warnings);
        assertEquals("{\n  users { id }\n}", s.query());
        assertNull(s.variables());
        GraphQl.Split two = GraphQl.split("{\n  a\n}\n\n{\n  \"v\": true\n}", warnings);
        assertEquals("{\n  a\n}", two.query(), "a shorthand query, then variables");
        assertEquals("{\n  \"v\": true\n}", two.variables());
        assertTrue(warnings.isEmpty());
    }

    @Test
    void aSecondSelectionBlockAfterABlankLineStaysInTheQuery() {
        GraphQl.Split s = GraphQl.split("query { a }\n\n{\n  b\n}", warnings);
        assertEquals("query { a }\n\n{\n  b\n}", s.query());
        assertNull(s.variables());
        assertTrue(warnings.isEmpty(), "nothing quoted: not variables");
    }

    @Test
    void brokenVariablesStayInTheQueryWithAWarning() {
        GraphQl.Split s = GraphQl.split("query { a }\n\n{\n  \"id\": 1,\n}", warnings);
        assertNull(s.variables());
        assertEquals(1, warnings.size());
    }

    @Test
    void anArrayOrTrailingTextIsNotVariables() {
        assertNull(GraphQl.split("query { a }\n\n[1, 2]", warnings).variables());
        assertNull(GraphQl.split("query { a }\n\n{\"a\": 1} trailing", warnings).variables());
    }

    @Test
    void theBodyIsQueryAndVariablesAsJson() {
        GraphQl.Body b = GraphQl.body("mutation M { add(t: \"x\") { id } }\n\n{\"n\": 2}", warnings);
        assertNull(b.problem());
        assertEquals("{\"query\":\"mutation M { add(t: \\\"x\\\") { id } }\",\"variables\":{\"n\":2}}", b.json());
        assertEquals("{\"query\":\"query { a }\"}", GraphQl.body("query { a }", warnings).json(), "no variables");
    }

    @Test
    void anEmptyQueryOrASubscriptionIsNotSent() {
        assertNotNull(GraphQl.body("  \n", warnings).problem());
        GraphQl.Body sub = GraphQl.body("subscription OnTick {\n  tick\n}", warnings);
        assertNull(sub.json());
        assertNotNull(sub.problem());
        assertNull(GraphQl.body("query { subscription }", warnings).problem(), "a field named subscription");
    }
}
