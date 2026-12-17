package com.editora.http;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import org.jspecify.annotations.Nullable;

/**
 * Where a followed redirect goes and what is sent there. The JDK client's {@code Redirect.NORMAL} rules — which
 * statuses are followed, the method and body after each, never from HTTPS to plain HTTP — with one change: on a
 * redirect to another origin (scheme, host or port), only the request headers in {@link #CROSS_ORIGIN} go along. The
 * JDK keeps every header there but {@code Authorization}, {@code Cookie}, {@code Origin}, {@code Referer} and
 * {@code Host}, so a key in {@code X-Api-Key}, {@code PRIVATE-TOKEN} or {@code X-Auth-Token} went to whatever host the
 * redirect named. What is dropped stays dropped for the rest of the chain. Pure.
 */
final class RedirectPolicy {

    /** Request headers that carry no credential, so they may follow a redirect to another origin. Lower case. */
    static final Set<String> CROSS_ORIGIN =
            Set.of("accept", "accept-encoding", "accept-language", "user-agent", "cache-control", "pragma");

    private RedirectPolicy() {}

    /**
     * The next request of a redirect chain.
     *
     * @param uri      where it goes
     * @param method   its method
     * @param keepBody whether the previous request's body is sent again (as the JDK: when the method is unchanged and
     *                 the status is not 303)
     * @param headers  the request headers it carries
     * @param dropped  the names of the headers left behind on this hop (as written, each once), empty when none
     */
    record Hop(URI uri, String method, boolean keepBody, List<String[]> headers, List<String> dropped) {}

    /**
     * The request that follows a response with {@code status} and {@code location} to the request
     * {@code method uri} with {@code headers} (and a body, when {@code hasBody}), or null when it is not followed: not
     * a 301/302/303/307/308, no {@code Location} or one that cannot be read, or a scheme the JDK would not follow
     * (HTTPS to HTTP, or neither).
     */
    static @Nullable Hop next(
            URI uri, String method, boolean hasBody, List<String[]> headers, int status, @Nullable String location) {
        if (!followable(status) || location == null) {
            return null;
        }
        URI target;
        try {
            target = uri.resolve(URI.create(location.strip()));
        } catch (RuntimeException unreadable) {
            return null;
        }
        if (!allowed(uri, target)) {
            return null;
        }
        String newMethod = method(status, method);
        boolean keepBody = hasBody && status != 303 && newMethod.equals(method);
        if (sameOrigin(uri, target)) {
            return new Hop(target, newMethod, keepBody, headers, List.of());
        }
        List<String[]> kept = new ArrayList<>();
        List<String> dropped = new ArrayList<>();
        for (String[] h : headers) {
            if (crossOrigin(h[0], keepBody)) {
                kept.add(h);
            } else if (dropped.stream().noneMatch(h[0]::equalsIgnoreCase)) {
                dropped.add(h[0]);
            }
        }
        return new Hop(target, newMethod, keepBody, List.copyOf(kept), List.copyOf(dropped));
    }

    /** Whether the JDK's {@code NORMAL} policy follows {@code status}: 301, 302, 303, 307 and 308. */
    static boolean followable(int status) {
        return switch (status) {
            case 301, 302, 303, 307, 308 -> true;
            default -> false;
        };
    }

    /** The method after a {@code status} redirect, as the JDK: a 303 is a GET, a 301/302 turns a POST into a GET. */
    static String method(int status, String method) {
        return switch (status) {
            case 301, 302 -> method.equals("POST") ? "GET" : method;
            case 303 -> "GET";
            default -> method;
        };
    }

    /** Whether {@code from} may be redirected to {@code to}: HTTP(S) only, and never from HTTPS to plain HTTP. */
    static boolean allowed(URI from, URI to) {
        String old = from.getScheme();
        String next = to.getScheme();
        if (next == null || to.getHost() == null) {
            return false;
        }
        return "https".equalsIgnoreCase(next) || ("http".equalsIgnoreCase(next) && "http".equalsIgnoreCase(old));
    }

    /** Whether {@code a} and {@code b} share scheme, host and port (the scheme's default port when none is given). */
    static boolean sameOrigin(URI a, URI b) {
        return a.getScheme() != null
                && a.getScheme().equalsIgnoreCase(b.getScheme())
                && a.getHost() != null
                && a.getHost().equalsIgnoreCase(b.getHost())
                && HttpHosts.port(a) == HttpHosts.port(b);
    }

    /** Whether header {@code name} goes to another origin; {@code Content-Type} only with the body it describes. */
    static boolean crossOrigin(String name, boolean keepBody) {
        String n = name.toLowerCase(Locale.ROOT);
        return CROSS_ORIGIN.contains(n) || (keepBody && n.equals("content-type"));
    }
}
