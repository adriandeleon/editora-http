package com.editora.http;

import java.util.ArrayList;
import java.util.List;

import org.jspecify.annotations.Nullable;

/**
 * Where each part of each request sits in a {@code .http} file, by line, using the parser's own rules: for a
 * tool that edits a request (a form, a refactoring) and must rewrite only the lines it changed, leaving
 * comments, directives, scripts and spacing elsewhere exactly as written.
 *
 * <p>All indices are 0-based lines of the text split on {@code \n}. Ranges are {@code [from, to)}.
 */
public final class HttpLayout {

    private HttpLayout() {}

    /**
     * One request's parts.
     *
     * @param request      the parser's view of it
     * @param separator    the {@code ###} line that opens the section, or -1 for a section the file starts with
     * @param prelude      {@code [sectionStart or separator+1, requestLine)}: comments, directives, {@code @var}
     *                     lines and pre-request scripts above the request line
     * @param requestLine  the method/URL line
     * @param urlEnd       the line after the URL's indented continuation lines ({@code requestLine + 1} without)
     * @param headersEnd   the line after the header block (the blank line, a handler, or the end)
     * @param bodyStart    the first body line ({@code == bodyEnd} when there is no body)
     * @param bodyEnd      the line after the body, blank lines before a handler included
     * @param trailerStart the first handler / {@code >>} / {@code <>} line, or {@code endLine + 1} without any
     * @param endLine      the request's last non-blank line
     * @param sectionEnd   the line after the section (the next {@code ###}, or the line count)
     */
    public record Layout(
            HttpFile.Request request,
            int separator,
            int preludeStart,
            int requestLine,
            int urlEnd,
            int headersEnd,
            int bodyStart,
            int bodyEnd,
            int trailerStart,
            int endLine,
            int sectionEnd) {

        /** The {@code @name} or {@code ###} title, or null. */
        public @Nullable String name() {
            return request.name();
        }
    }

    /** The layout of every request in {@code text}, in file order. */
    public static List<Layout> of(String text) {
        List<HttpFile.Request> requests = HttpFile.parse(text);
        String[] lines = (text == null ? "" : text).split("\n", -1);
        List<Layout> out = new ArrayList<>(requests.size());
        for (HttpFile.Request r : requests) {
            out.add(layout(lines, r));
        }
        return out;
    }

    private static Layout layout(String[] lines, HttpFile.Request r) {
        int sectionStart = r.sectionStart();
        boolean hasSeparator = sectionStart < lines.length && HttpFile.isSeparator(lines[sectionStart]);
        int separator = hasSeparator ? sectionStart : -1;
        int preludeStart = hasSeparator ? sectionStart + 1 : sectionStart;
        int last = r.endLine(); // inclusive
        int limit = last + 1;

        int i = r.startLine() + 1;
        while (i < limit && HttpFile.isUrlContinuation(lines[i])) {
            i++;
        }
        int urlEnd = i;

        boolean trailerStarted = false;
        for (; i < limit && !lines[i].strip().isEmpty(); i++) {
            String t = lines[i].strip();
            if (HttpFile.isComment(t)) {
                continue;
            }
            if (HttpFile.isTrailerLine(t)) {
                trailerStarted = true;
                break;
            }
        }
        int headersEnd = i;

        int bodyStart;
        int trailerStart;
        if (trailerStarted) {
            bodyStart = headersEnd;
            trailerStart = headersEnd;
        } else {
            while (i < limit && lines[i].strip().isEmpty()) {
                i++;
            }
            bodyStart = i;
            while (i < limit && !HttpFile.isTrailerLine(lines[i].strip())) {
                i++;
            }
            trailerStart = i;
        }
        int bodyEnd = trailerStart;
        return new Layout(
                r, separator, preludeStart, r.startLine(), urlEnd, headersEnd, bodyStart, bodyEnd, trailerStart, last,
                r.sectionEnd() + 1); // the parser's sectionEnd is inclusive
    }
}
