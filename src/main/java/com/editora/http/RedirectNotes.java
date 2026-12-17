package com.editora.http;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;

import org.jspecify.annotations.Nullable;

import static com.editora.http.support.Messages.tr;

/** Warnings about where redirects led. Pure apart from the message catalog. */
final class RedirectNotes {

    private RedirectNotes() {}

    /**
     * The warnings about a response that {@code url} led to at {@code finalUri} through {@code redirects}:
     * {@code dropped} names the request headers that were not sent on from {@code droppedAt}, the first URI of another
     * origin ({@link RedirectPolicy}); never their values.
     */
    static List<String> warnings(
            String url,
            URI finalUri,
            List<URI> redirects,
            int status,
            java.net.http.HttpHeaders responseHeaders,
            @Nullable URI droppedAt,
            List<String> dropped,
            boolean follow) {
        List<String> out = new ArrayList<>();
        URI start;
        try {
            start = URI.create(url);
        } catch (RuntimeException e) {
            return out;
        }
        if (!redirects.isEmpty() && !dropped.isEmpty()) {
            out.add(tr(
                    "status.http.warn.redirectedHostDropped",
                    HttpHosts.authority(droppedAt == null ? finalUri : droppedAt),
                    String.join(", ", dropped)));
        } else if (!redirects.isEmpty() && !RedirectPolicy.sameOrigin(start, finalUri)) {
            out.add(tr("status.http.warn.redirectedHost", HttpHosts.authority(finalUri)));
        }
        String location = responseHeaders.firstValue("Location").orElse(null);
        if (follow && status >= 300 && status < 400 && location != null) {
            // The client makes at most HttpClientService.REDIRECT_LIMIT exchanges, so it follows
            // HttpClientService.REDIRECT_LIMIT - 1 redirects and
            // hands back the next 3xx: the chain counts the followed ones, plus this one.
            if (redirects.size() >= HttpClientService.REDIRECT_LIMIT - 1) {
                out.add(tr("status.http.warn.redirectLimit", redirects.size() + 1));
            } else if ("https".equalsIgnoreCase(finalUri.getScheme())
                    && location.regionMatches(true, 0, "http:", 0, 5)) {
                out.add(tr("status.http.warn.redirectDowngrade", location));
            }
        }
        return out;
    }
}
