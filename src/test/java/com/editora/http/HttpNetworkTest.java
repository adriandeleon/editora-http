package com.editora.http;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

import com.editora.http.support.Messages;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsExchange;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The proxy and TLS end to end: a proxy on loopback that answers for any host, and an HTTPS server with a self-signed
 * certificate that asks for (but does not require) a client certificate and says whose it got.
 */
class HttpNetworkTest {

    @TempDir
    static Path dir;

    private static HttpsServer https;
    private static HttpServer proxy;
    private static final List<String> proxied = new CopyOnWriteArrayList<>();
    private static volatile boolean proxyWantsAuth;

    @BeforeAll
    static void start() throws Exception {
        Messages.init("en");
        keytool("server", "CN=localhost");
        keytool("client", "CN=arana-client");

        https = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        SSLContext serverCtx = SSLContext.getInstance("TLS");
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(load(dir.resolve("server.p12")), "changeit".toCharArray());
        serverCtx.init(kmf.getKeyManagers(), new TrustManager[] {new AnyClient()}, null);
        https.setHttpsConfigurator(new HttpsConfigurator(serverCtx) {
            @Override
            public void configure(HttpsParameters params) {
                SSLParameters p = serverCtx.getDefaultSSLParameters();
                p.setWantClientAuth(true);
                params.setSSLParameters(p);
            }
        });
        https.createContext("/", ex -> {
            String who = "none";
            try {
                var peers = ((HttpsExchange) ex).getSSLSession().getPeerCertificates();
                who = ((X509Certificate) peers[0]).getSubjectX500Principal().getName();
            } catch (javax.net.ssl.SSLPeerUnverifiedException noCertificate) {
                // none sent
            }
            byte[] out = who.getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, out.length);
            ex.getResponseBody().write(out);
            ex.close();
        });
        https.start();

        proxy = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        proxy.createContext("/", ex -> {
            String auth = ex.getRequestHeaders().getFirst("Proxy-Authorization");
            if (proxyWantsAuth && auth == null) {
                ex.getResponseHeaders().add("Proxy-Authenticate", "Basic realm=\"proxy\"");
                ex.sendResponseHeaders(407, -1);
                ex.close();
                return;
            }
            proxied.add(ex.getRequestURI() + (auth == null ? "" : " " + auth));
            byte[] out = "via proxy".getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, out.length);
            ex.getResponseBody().write(out);
            ex.close();
        });
        proxy.start();
    }

    @AfterAll
    static void stop() {
        https.stop(0);
        proxy.stop(0);
    }

    private static void keytool(String name, String dname) throws Exception {
        Path keytool = Path.of(System.getProperty("java.home"), "bin", "keytool");
        Process p = new ProcessBuilder(
                        keytool.toString(), "-genkeypair", "-alias", name, "-keyalg", "RSA", "-keysize", "2048",
                        "-dname", dname, "-ext", "SAN=ip:127.0.0.1,dns:localhost", "-validity", "2",
                        "-storetype", "PKCS12", "-keystore", dir.resolve(name + ".p12").toString(),
                        "-storepass", "changeit", "-keypass", "changeit")
                .redirectErrorStream(true)
                .start();
        p.getInputStream().readAllBytes();
        assertEquals(0, p.waitFor());
    }

    private static KeyStore load(Path p12) throws Exception {
        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (var in = Files.newInputStream(p12)) {
            ks.load(in, "changeit".toCharArray());
        }
        return ks;
    }

    private static final class AnyClient implements X509TrustManager {
        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) {}

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) {}

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    }

    private static HttpExchange send(HttpClientService svc, String url, Map<String, String> env) throws Exception {
        HttpFile.Parsed req = HttpFile.parseRequest(HttpFile.parse("GET " + url + "\n").get(0));
        AtomicReference<HttpExchange> got = new AtomicReference<>();
        CountDownLatch done = new CountDownLatch(1);
        svc.run(req, env, dir, new CapturedResponses(), SecretGate.UNCHECKED, ex -> {
            got.set(ex);
            done.countDown();
        });
        assertTrue(done.await(30, TimeUnit.SECONDS));
        svc.shutdown();
        return got.get();
    }

    private static String httpsUrl() {
        return "https://127.0.0.1:" + https.getAddress().getPort() + "/";
    }

    private static String proxyUrl() {
        return "http://127.0.0.1:" + proxy.getAddress().getPort();
    }

    // --- TLS ---

    @Test
    void aSelfSignedServerFailsUnlessCheckingIsOff() throws Exception {
        HttpExchange checked = send(new HttpClientService(Runnable::run), httpsUrl(), Map.of());
        assertTrue(checked.result().failed(), "self-signed: refused");

        HttpExchange off = send(
                new HttpClientService(Runnable::run), httpsUrl(), Map.of("SSLConfiguration.verifyHostCertificate", "false"));
        assertEquals(200, off.result().status());
        assertEquals("none", off.result().body());
        assertTrue(off.result().warnings().stream().anyMatch(w -> w.contains("not checked")), off.result().warnings().toString());

        var svc = new HttpClientService(Runnable::run);
        svc.setVerifyCertificates(false);
        assertEquals(200, send(svc, httpsUrl(), Map.of()).result().status(), "the app's setting");
        var on = new HttpClientService(Runnable::run);
        assertTrue(
                send(on, httpsUrl(), Map.of("SSLConfiguration.verifyHostCertificate", "true")).result().failed(),
                "an environment cannot turn checking on past the app... nor off unless it says false");
    }

    @Test
    void aPkcs12ClientCertificateIsSent() throws Exception {
        HttpExchange ex = send(
                new HttpClientService(Runnable::run),
                httpsUrl(),
                Map.of(
                        "SSLConfiguration.verifyHostCertificate", "false",
                        "SSLConfiguration.clientCertificate", "client.p12",
                        "SSLConfiguration.hasCertificatePassphrase", "true",
                        "SSLConfiguration.clientCertificatePassphrase", "changeit"));
        assertNull(ex.result().error(), ex.result().error());
        assertEquals("CN=arana-client", ex.result().body());
    }

    /** The client's certificate and key as PEM files: PKCS#8, and (with openssl) PKCS#1 and encrypted PKCS#8. */
    private static void pem() throws Exception {
        KeyStore ks = load(dir.resolve("client.p12"));
        var cert = ks.getCertificate("client");
        var key = ks.getKey("client", "changeit".toCharArray());
        Files.writeString(dir.resolve("client.crt"), pem("CERTIFICATE", cert.getEncoded()));
        Files.writeString(dir.resolve("client.key"), pem("PRIVATE KEY", key.getEncoded()));
        Files.writeString(
                dir.resolve("both.pem"),
                pem("CERTIFICATE", cert.getEncoded()) + pem("PRIVATE KEY", key.getEncoded()));
    }

    private static String pem(String kind, byte[] der) {
        return "-----BEGIN " + kind + "-----\n" + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der)
                + "\n-----END " + kind + "-----\n";
    }

    @Test
    void pemCertificatesAndKeysAreRead() throws Exception {
        pem();
        Map<String, String> env = new HashMap<>(Map.of(
                "SSLConfiguration.verifyHostCertificate", "false",
                "SSLConfiguration.clientCertificate", dir.resolve("client.crt").toString(),
                "SSLConfiguration.clientCertificateKey", "client.key"));
        assertEquals("CN=arana-client", send(new HttpClientService(Runnable::run), httpsUrl(), env).result().body());

        Map<String, String> both = Map.of(
                "SSLConfiguration.verifyHostCertificate", "false",
                "SSLConfiguration.clientCertificate", "both.pem");
        HttpExchange one = send(new HttpClientService(Runnable::run), httpsUrl(), both);
        assertEquals("CN=arana-client", one.result().body(), String.valueOf(one.result().error()));
    }

    @Test
    void pkcs1AndEncryptedKeysAreReadToo() throws Exception {
        pem();
        assumeTrue(openssl("version"), "openssl is not installed");
        assertTrue(openssl("pkey", "-in", "client.key", "-traditional", "-out", "rsa.key"));
        assertTrue(Files.readString(dir.resolve("rsa.key")).contains("BEGIN RSA PRIVATE KEY"));
        Map<String, String> rsa = Map.of(
                "SSLConfiguration.verifyHostCertificate", "false",
                "SSLConfiguration.clientCertificate", "client.crt",
                "SSLConfiguration.clientCertificateKey", "rsa.key");
        assertEquals("CN=arana-client", send(new HttpClientService(Runnable::run), httpsUrl(), rsa).result().body());

        assertTrue(openssl(
                "pkcs8", "-topk8", "-in", "client.key", "-v2", "aes-256-cbc", "-passout", "pass:s3cret", "-out", "enc.key"));
        Map<String, String> enc = new HashMap<>(Map.of(
                "SSLConfiguration.verifyHostCertificate", "false",
                "SSLConfiguration.clientCertificate", "client.crt",
                "SSLConfiguration.clientCertificateKey", "enc.key",
                "SSLConfiguration.hasCertificatePassphrase", "true"));
        HttpExchange noPass = send(new HttpClientService(Runnable::run), httpsUrl(), enc);
        assertTrue(noPass.result().error().contains("clientCertificatePassphrase"), noPass.result().error());
        enc.put("SSLConfiguration.clientCertificatePassphrase", "wrong");
        HttpExchange wrong = send(new HttpClientService(Runnable::run), httpsUrl(), enc);
        assertTrue(wrong.result().error().contains("passphrase does not open"), wrong.result().error());
        enc.put("SSLConfiguration.clientCertificatePassphrase", "s3cret");
        assertEquals("CN=arana-client", send(new HttpClientService(Runnable::run), httpsUrl(), enc).result().body());
    }

    private static boolean openssl(String... args) {
        try {
            var cmd = new java.util.ArrayList<String>(List.of("openssl"));
            cmd.addAll(List.of(args));
            Process p = new ProcessBuilder(cmd).directory(dir.toFile()).redirectErrorStream(true).start();
            p.getInputStream().readAllBytes();
            return p.waitFor() == 0;
        } catch (IOException | InterruptedException notThere) {
            return false;
        }
    }

    @Test
    void aMissingCertificateKeepsTheRequestUnsent() throws Exception {
        HttpExchange ex = send(
                new HttpClientService(Runnable::run),
                httpsUrl(),
                Map.of("SSLConfiguration.clientCertificate", "nope.p12"));
        assertTrue(ex.result().error().startsWith("Not sent"), ex.result().error());
        assertTrue(ex.result().error().contains("nope.p12"), ex.result().error());
    }

    // --- the proxy ---

    @Test
    void aManualProxyCarriesTheRequestAndItsCredentials() throws Exception {
        proxied.clear();
        var svc = new HttpClientService(Runnable::run);
        svc.setProxy(HttpNetwork.ProxySettings.parse(proxyUrl(), List.of()));
        HttpExchange ex = send(svc, "http://api.example.invalid/items?x=1", Map.of());
        assertEquals("via proxy", ex.result().body());
        assertEquals(List.of("http://api.example.invalid/items?x=1"), proxied);

        proxied.clear();
        proxyWantsAuth = true;
        try {
            var withAuth = new HttpClientService(Runnable::run);
            withAuth.setProxy(HttpNetwork.ProxySettings.parse(
                    "http://ann:p%40ss@127.0.0.1:" + proxy.getAddress().getPort(), List.of()));
            assertEquals("via proxy", send(withAuth, "http://api.example.invalid/", Map.of()).result().body());
            String basic = "Basic " + Base64.getEncoder().encodeToString("ann:p@ss".getBytes(StandardCharsets.UTF_8));
            assertEquals(List.of("http://api.example.invalid/ " + basic), proxied);
        } finally {
            proxyWantsAuth = false;
        }
    }

    @Test
    void theSystemProxyComesFromTheEnvironmentAndNoProxyGoesDirect() throws Exception {
        proxied.clear();
        var svc = new HttpClientService(Runnable::run);
        svc.processEnv = Map.of("HTTP_PROXY", proxyUrl(), "NO_PROXY", "direct.example.invalid");
        assertEquals("via proxy", send(svc, "http://a.example.invalid/", Map.of()).result().body());
        var again = new HttpClientService(Runnable::run);
        again.processEnv = Map.of("HTTP_PROXY", proxyUrl(), "NO_PROXY", "direct.example.invalid");
        assertTrue(send(again, "http://x.direct.example.invalid/", Map.of()).result().failed(), "direct: no such host");
        var none = new HttpClientService(Runnable::run);
        none.setProxy(HttpNetwork.ProxySettings.NONE);
        none.processEnv = Map.of("HTTP_PROXY", proxyUrl());
        assertTrue(send(none, "http://a.example.invalid/", Map.of()).result().failed(), "no proxy: no such host");
        assertEquals(List.of("http://a.example.invalid/"), proxied);
    }

    @Test
    void loopbackAndNoProxyHostsGoDirect() {
        assertTrue(HttpNetwork.direct("localhost", List.of()));
        assertTrue(HttpNetwork.direct("127.0.0.1", List.of()));
        assertTrue(HttpNetwork.direct("[::1]", List.of()));
        assertTrue(HttpNetwork.direct("api.corp.example", List.of(".corp.example")));
        assertTrue(HttpNetwork.direct("corp.example", List.of("corp.example:8080")));
        assertTrue(HttpNetwork.direct("anything", List.of("*")));
        assertTrue(HttpNetwork.direct("a.b.example", List.of("*.b.example")));
        assertFalse(HttpNetwork.direct("notcorp.example", List.of("corp.example")));
        assertEquals(List.of("a", "b.c", "d"), HttpNetwork.ProxySettings.hosts(" a, b.c  d "));
        assertThrows(IllegalArgumentException.class, () -> HttpNetwork.ProxySettings.parse("http://", List.of()));
        var p = HttpNetwork.ProxySettings.parse("proxy.corp:3128", List.of());
        assertEquals("proxy.corp", p.host());
        assertEquals(3128, p.port());
        assertNull(p.user());
    }

    @Test
    void theCommandLineTakesProxyAndInsecure() {
        var o = HttpCli.parse(List.of("--proxy", "http://p:1", "-k", "a.http"));
        assertEquals(HttpNetwork.ProxySettings.Mode.MANUAL, o.proxy().mode());
        assertTrue(o.insecure());
        assertEquals(HttpNetwork.ProxySettings.Mode.NONE, HttpCli.parse(List.of("--no-proxy", "a.http")).proxy().mode());
        assertEquals(HttpNetwork.ProxySettings.Mode.SYSTEM, HttpCli.parse(List.of("a.http")).proxy().mode());
        assertThrows(
                IllegalArgumentException.class, () -> HttpCli.parse(List.of("--proxy", "http://p:1", "--no-proxy", "a.http")));
    }
}
