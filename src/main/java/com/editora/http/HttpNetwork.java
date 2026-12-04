package com.editora.http;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.Authenticator;
import java.net.InetSocketAddress;
import java.net.PasswordAuthentication;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.SocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.EncryptedPrivateKeyInfo;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.net.ssl.KeyManager;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;

import org.jspecify.annotations.Nullable;

import static com.editora.http.support.Messages.tr;

/**
 * How requests reach the network: the proxy, and TLS (whether the server's certificate is checked, and the client
 * certificate sent). The proxy is the app's ({@link HttpClientService#setProxy}); TLS is the environment's, written
 * the JetBrains way in an env file:
 *
 * <pre>{@code
 * "dev": {"SSLConfiguration": {
 *     "clientCertificate": "certs/client.pem", "clientCertificateKey": "certs/client-key.pem",
 *     "hasCertificatePassphrase": true, "clientCertificatePassphrase": "{{certPass}}",
 *     "verifyHostCertificate": false}}
 * }</pre>
 *
 * A certificate is a PEM file (with its key in the same file, or in {@code clientCertificateKey}: PKCS#8, encrypted
 * PKCS#8 or PKCS#1 RSA) or a PKCS#12 file ({@code .p12}, {@code .pfx}); a relative path is the request file's folder's.
 * The passphrase, which JetBrains asks for, is {@code clientCertificatePassphrase} here (a {@code {{variable}}} from the
 * private env file). Loopback hosts never go through a proxy.
 */
public final class HttpNetwork {

    private HttpNetwork() {}

    // --- the proxy ---------------------------------------------------------------------------------------

    /**
     * The proxy requests go through: the system's ({@code HTTPS_PROXY}/{@code HTTP_PROXY} and {@code NO_PROXY} when
     * set, else the OS settings Java reads), none, or one given. {@code noProxy} lists hosts that go direct
     * ({@code example.com} also covers its subdomains, {@code *} every host).
     */
    public record ProxySettings(
            Mode mode, String host, int port, @Nullable String user, @Nullable String password, List<String> noProxy) {

        public enum Mode {
            SYSTEM,
            NONE,
            MANUAL
        }

        public static final ProxySettings SYSTEM = new ProxySettings(Mode.SYSTEM, "", 0, null, null, List.of());
        public static final ProxySettings NONE = new ProxySettings(Mode.NONE, "", 0, null, null, List.of());

        public ProxySettings {
            host = host == null ? "" : host.strip();
            noProxy = noProxy == null ? List.of() : List.copyOf(noProxy);
        }

        /** A proxy written as a URL: {@code http://user:pass@host:port}, or {@code host:port}. */
        public static ProxySettings parse(String url, List<String> noProxy) {
            String u = url.strip();
            if (!u.contains("://")) {
                u = "http://" + u;
            }
            URI uri;
            try {
                uri = URI.create(u);
            } catch (IllegalArgumentException bad) {
                throw new IllegalArgumentException(tr("http.proxy.bad", url));
            }
            if (uri.getHost() == null) {
                throw new IllegalArgumentException(tr("http.proxy.bad", url));
            }
            String user = null;
            String password = null;
            if (uri.getRawUserInfo() != null) {
                String[] parts = uri.getRawUserInfo().split(":", 2);
                user = URLDecoder.decode(parts[0], StandardCharsets.UTF_8);
                password = parts.length > 1 ? URLDecoder.decode(parts[1], StandardCharsets.UTF_8) : "";
            }
            int port = uri.getPort() > 0 ? uri.getPort() : "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80;
            return new ProxySettings(Mode.MANUAL, uri.getHost(), port, user, password, noProxy);
        }

        /** {@code NO_PROXY}'s form: hosts separated by commas or spaces. */
        public static List<String> hosts(@Nullable String list) {
            List<String> out = new ArrayList<>();
            if (list != null) {
                for (String h : list.split("[,\\s]+")) {
                    if (!h.isBlank()) {
                        out.add(h.strip());
                    }
                }
            }
            return out;
        }
    }

    /** What a client is built with for {@code settings}: its proxy selector (null: Java's default) and authenticator. */
    record Route(@Nullable ProxySelector selector, @Nullable Authenticator authenticator) {}

    /** The route for {@code settings}, the process environment being {@code env} (for {@code HTTPS_PROXY} and friends). */
    static Route route(ProxySettings settings, Map<String, String> env) {
        return switch (settings.mode()) {
            case NONE -> new Route(HttpClient.Builder.NO_PROXY, null);
            case MANUAL -> {
                Proxy p = new Proxy(Proxy.Type.HTTP, InetSocketAddress.createUnresolved(settings.host(), settings.port()));
                yield new Route(
                        new Selector(p, p, settings.noProxy()), authenticator(settings.user(), settings.password()));
            }
            case SYSTEM -> {
                String https = first(env, "HTTPS_PROXY", "https_proxy");
                String http = first(env, "HTTP_PROXY", "http_proxy");
                if (https == null && http == null) {
                    yield new Route(ProxySelector.getDefault(), null);
                }
                List<String> no = ProxySettings.hosts(first(env, "NO_PROXY", "no_proxy"));
                ProxySettings hs = https == null ? null : ProxySettings.parse(https, no);
                ProxySettings h = http == null ? null : ProxySettings.parse(http, no);
                ProxySettings creds = hs != null && hs.user() != null ? hs : h;
                yield new Route(
                        new Selector(proxy(h), proxy(hs != null ? hs : h), no),
                        creds == null ? null : authenticator(creds.user(), creds.password()));
            }
        };
    }

    private static @Nullable Proxy proxy(@Nullable ProxySettings s) {
        return s == null ? null : new Proxy(Proxy.Type.HTTP, InetSocketAddress.createUnresolved(s.host(), s.port()));
    }

    private static @Nullable String first(Map<String, String> env, String... names) {
        for (String n : names) {
            String v = env.get(n);
            if (v != null && !v.isBlank()) {
                return v.strip();
            }
        }
        return null;
    }

    private static @Nullable Authenticator authenticator(@Nullable String user, @Nullable String password) {
        if (user == null || user.isEmpty()) {
            return null;
        }
        char[] pass = (password == null ? "" : password).toCharArray();
        return new Authenticator() {
            @Override
            protected @Nullable PasswordAuthentication getPasswordAuthentication() {
                return getRequestorType() == RequestorType.PROXY ? new PasswordAuthentication(user, pass) : null;
            }
        };
    }

    /** Whether {@code host} goes direct: a loopback address, or one {@code noProxy} names. */
    static boolean direct(String host, List<String> noProxy) {
        String h = host == null ? "" : host.toLowerCase(Locale.ROOT);
        if (h.startsWith("[") && h.endsWith("]")) {
            h = h.substring(1, h.length() - 1);
        }
        if (h.equals("localhost") || h.endsWith(".localhost") || h.startsWith("127.") || h.equals("::1")) {
            return true;
        }
        for (String n : noProxy) {
            String e = n.toLowerCase(Locale.ROOT).strip();
            int colon = e.lastIndexOf(':');
            if (colon > 0 && !e.contains("]") && e.indexOf(':') == colon) {
                e = e.substring(0, colon); // a port in NO_PROXY: the host is what counts
            }
            if (e.equals("*")) {
                return true;
            }
            if (e.startsWith("*.")) {
                e = e.substring(1);
            }
            String bare = e.startsWith(".") ? e.substring(1) : e;
            if (h.equals(bare) || h.endsWith("." + bare)) {
                return true;
            }
        }
        return false;
    }

    /** One proxy for {@code http}, one for {@code https}, except for hosts that go direct. */
    private static final class Selector extends ProxySelector {
        private final @Nullable Proxy http;
        private final @Nullable Proxy https;
        private final List<String> noProxy;

        Selector(@Nullable Proxy http, @Nullable Proxy https, List<String> noProxy) {
            this.http = http;
            this.https = https;
            this.noProxy = noProxy;
        }

        @Override
        public List<Proxy> select(URI uri) {
            String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            Proxy p = scheme.equals("https") || scheme.equals("wss") ? https : http;
            if (p == null || direct(uri.getHost(), noProxy)) {
                return List.of(Proxy.NO_PROXY);
            }
            return List.of(p);
        }

        @Override
        public void connectFailed(URI uri, SocketAddress sa, IOException ioe) {
            // nothing to remember: the request reports the failure
        }
    }

    // --- TLS ---------------------------------------------------------------------------------------------

    /** The environment's TLS settings, as written (paths not yet read). */
    record Tls(
            boolean verify,
            @Nullable String certificate,
            @Nullable String key,
            boolean hasPassphrase,
            @Nullable String passphrase) {

        static final Tls DEFAULT = new Tls(true, null, null, false, null);

        boolean isDefault() {
            return verify && certificate == null;
        }

        /** What tells two settings apart without keeping the passphrase in a map key. */
        String fingerprint() {
            try {
                byte[] h = MessageDigest.getInstance("SHA-256")
                        .digest((certificate + "\u0000" + key + "\u0000" + passphrase).getBytes(StandardCharsets.UTF_8));
                return verify + ":" + HexFormat.of().formatHex(h);
            } catch (GeneralSecurityException impossible) {
                throw new IllegalStateException(impossible);
            }
        }
    }

    /** Why a TLS setting cannot be used: the message is the user's. */
    static final class TlsProblem extends Exception {
        private static final long serialVersionUID = 1L;

        TlsProblem(String message) {
            super(message, null, false, false);
        }
    }

    /**
     * The environment's {@code SSLConfiguration} ({@code env} its resolved, flattened values), with
     * {@code verifyDefault} as the app's setting: an environment can turn checking off, never back on.
     */
    static Tls tls(Map<String, String> env, boolean verifyDefault) {
        String p = "SSLConfiguration.";
        String verify = env.get(p + "verifyHostCertificate");
        boolean v = verifyDefault && (verify == null || !verify.strip().equalsIgnoreCase("false"));
        String cert = blankToNull(env.get(p + "clientCertificate"));
        String key = blankToNull(env.get(p + "clientCertificateKey"));
        boolean hasPass = "true".equalsIgnoreCase(String.valueOf(env.get(p + "hasCertificatePassphrase")).strip());
        String pass = env.get(p + "clientCertificatePassphrase");
        return new Tls(v, cert, key, hasPass || (pass != null && !pass.isEmpty()), pass);
    }

    private static @Nullable String blankToNull(@Nullable String s) {
        return s == null || s.isBlank() ? null : s.strip();
    }

    /** The SSL context for {@code tls}, paths read against {@code dir}; null for Java's default. */
    static @Nullable SSLContext context(Tls tls, @Nullable Path dir) throws TlsProblem {
        if (tls.isDefault()) {
            return null;
        }
        try {
            KeyManager[] keys = tls.certificate() == null ? null : keyManagers(tls, dir);
            TrustManager[] trust = tls.verify() ? null : new TrustManager[] {new TrustAll()};
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(keys, trust, null);
            return ctx;
        } catch (GeneralSecurityException e) {
            throw new TlsProblem(tr("http.tls.certificate", tls.certificate(), message(e)));
        }
    }

    private static KeyManager[] keyManagers(Tls tls, @Nullable Path dir) throws TlsProblem, GeneralSecurityException {
        Path certFile = path(String.valueOf(tls.certificate()), dir);
        if (tls.hasPassphrase() && (tls.passphrase() == null || tls.passphrase().isEmpty())) {
            throw new TlsProblem(tr("http.tls.noPassphrase", certFile));
        }
        char[] pass = tls.passphrase() == null ? new char[0] : tls.passphrase().toCharArray();
        byte[] certBytes = read(certFile);
        KeyStore store = KeyStore.getInstance("PKCS12");
        String name = certFile.getFileName() == null ? "" : certFile.getFileName().toString().toLowerCase(Locale.ROOT);
        if (name.endsWith(".p12") || name.endsWith(".pfx") || !new String(certBytes, StandardCharsets.ISO_8859_1).contains("-----BEGIN")) {
            try (InputStream in = new ByteArrayInputStream(certBytes)) {
                store.load(in, pass);
            } catch (IOException e) {
                throw new TlsProblem(tr("http.tls.certificate", certFile, message(e)));
            }
        } else {
            String pem = new String(certBytes, StandardCharsets.US_ASCII);
            // Only the certificates: a key in the same file is not one, and would stop the parse.
            StringBuilder certs = new StringBuilder();
            Matcher cm = CERT.matcher(pem);
            while (cm.find()) {
                certs.append(cm.group()).append('\n');
            }
            List<Certificate> chain = new ArrayList<>(CertificateFactory.getInstance("X.509")
                    .generateCertificates(
                            new ByteArrayInputStream(certs.toString().getBytes(StandardCharsets.US_ASCII))));
            if (chain.isEmpty()) {
                throw new TlsProblem(tr("http.tls.certificate", certFile, "no certificate"));
            }
            String keyPem = pem;
            Path keyFile = certFile;
            if (tls.key() != null) {
                keyFile = path(tls.key(), dir);
                keyPem = new String(read(keyFile), StandardCharsets.US_ASCII);
            }
            PrivateKey key = privateKey(keyPem, pass, keyFile);
            try {
                store.load(null, null);
            } catch (IOException cannotHappen) {
                throw new TlsProblem(tr("http.tls.certificate", certFile, message(cannotHappen)));
            }
            store.setKeyEntry("client", key, pass, chain.toArray(new Certificate[0]));
        }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(store, pass);
        return kmf.getKeyManagers();
    }

    private static final Pattern CERT =
            Pattern.compile("-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\\s]*?-----END CERTIFICATE-----");

    private static final Pattern PEM = Pattern.compile(
            "-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----([A-Za-z0-9+/=\\s:,-]*?)-----END \\1-----", Pattern.DOTALL);

    /** The private key in {@code pem}: PKCS#8, encrypted PKCS#8 (with {@code pass}) or PKCS#1 RSA. */
    static PrivateKey privateKey(String pem, char[] pass, Path file) throws TlsProblem {
        Matcher m = PEM.matcher(pem);
        if (!m.find()) {
            throw new TlsProblem(tr("http.tls.noKey", file));
        }
        String kind = m.group(1);
        String body = m.group(2);
        if (body.contains("Proc-Type:") || body.contains("DEK-Info:")) {
            throw new TlsProblem(tr("http.tls.keyFormat", file, kind));
        }
        byte[] der = Base64.getMimeDecoder().decode(body.strip());
        try {
            byte[] pkcs8 =
                    switch (kind) {
                        case "PRIVATE KEY" -> der;
                        case "ENCRYPTED PRIVATE KEY" -> decrypt(der, pass, file);
                        case "RSA PRIVATE KEY" -> rsaToPkcs8(der);
                        default -> throw new TlsProblem(tr("http.tls.keyFormat", file, kind));
                    };
            for (String alg : List.of("RSA", "EC", "Ed25519", "Ed448", "RSASSA-PSS", "DSA")) {
                try {
                    return KeyFactory.getInstance(alg).generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
                } catch (GeneralSecurityException notThisOne) {
                    // try the next algorithm
                }
            }
            throw new TlsProblem(tr("http.tls.keyFormat", file, kind));
        } catch (GeneralSecurityException e) {
            throw new TlsProblem(tr("http.tls.certificate", file, message(e)));
        }
    }

    private static byte[] decrypt(byte[] der, char[] pass, Path file) throws TlsProblem, GeneralSecurityException {
        if (pass.length == 0) {
            throw new TlsProblem(tr("http.tls.noPassphrase", file));
        }
        try {
            EncryptedPrivateKeyInfo info = new EncryptedPrivateKeyInfo(der);
            String alg = info.getAlgParameters() != null ? info.getAlgParameters().toString() : info.getAlgName();
            SecretKeyFactory f = SecretKeyFactory.getInstance(alg);
            Cipher c = Cipher.getInstance(alg);
            c.init(Cipher.DECRYPT_MODE, f.generateSecret(new PBEKeySpec(pass)), info.getAlgParameters());
            return info.getKeySpec(c).getEncoded();
        } catch (IOException e) {
            throw new TlsProblem(tr("http.tls.certificate", file, message(e)));
        } catch (GeneralSecurityException wrongPassphrase) {
            throw new TlsProblem(tr("http.tls.badPassphrase", file));
        }
    }

    /** A PKCS#1 RSA key wrapped as PKCS#8: the RSA algorithm identifier, then the key as an octet string. */
    static byte[] rsaToPkcs8(byte[] pkcs1) {
        byte[] algorithm = {0x30, 0x0d, 0x06, 0x09, 0x2a, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xf7, 0x0d, 0x01, 0x01,
            0x01, 0x05, 0x00};
        byte[] version = {0x02, 0x01, 0x00};
        byte[] octet = concat(new byte[] {0x04}, length(pkcs1.length), pkcs1);
        byte[] content = concat(version, algorithm, octet);
        return concat(new byte[] {0x30}, length(content.length), content);
    }

    private static byte[] length(int n) {
        if (n < 0x80) {
            return new byte[] {(byte) n};
        }
        if (n < 0x100) {
            return new byte[] {(byte) 0x81, (byte) n};
        }
        if (n < 0x10000) {
            return new byte[] {(byte) 0x82, (byte) (n >> 8), (byte) n};
        }
        return new byte[] {(byte) 0x83, (byte) (n >> 16), (byte) (n >> 8), (byte) n};
    }

    private static byte[] concat(byte[]... parts) {
        int size = 0;
        for (byte[] p : parts) {
            size += p.length;
        }
        byte[] out = new byte[size];
        int at = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, at, p.length);
            at += p.length;
        }
        return out;
    }

    private static Path path(String file, @Nullable Path dir) {
        Path p = Path.of(file.startsWith("~/") ? System.getProperty("user.home") + file.substring(1) : file);
        return p.isAbsolute() || dir == null ? p : dir.resolve(p).normalize();
    }

    private static byte[] read(Path file) throws TlsProblem {
        try {
            if (Files.size(file) > 1024 * 1024) {
                throw new TlsProblem(tr("http.tls.certificate", file, "larger than 1 MB"));
            }
            return Files.readAllBytes(file);
        } catch (IOException e) {
            throw new TlsProblem(tr("http.tls.unreadable", file));
        }
    }

    private static String message(Throwable e) {
        Throwable root = e;
        while (root.getCause() != null && root.getCause() != root) {
            root = root.getCause();
        }
        String m = root.getMessage();
        return m == null || m.isBlank() ? root.getClass().getSimpleName() : m;
    }

    /** Accepts any server certificate, and any name: what {@code "verifyHostCertificate": false} asks for. */
    private static final class TrustAll extends X509ExtendedTrustManager {
        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, java.net.Socket socket) {}

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, java.net.Socket socket) {}

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) {}

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) {}

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) {}

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) {}

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }
}
