"""JH105 in the languages the recall benchmark found it did not read (references/recall.md): curl in C, C++ and PHP,
OpenSSL, Boost.Asio, Qt and cpr, Ruby's VERIFY_NONE and HTTP client switches, PHP's string-keyed options, Java and
Kotlin trust managers and host name verifiers, Android's SSL error handler, Dart's certificate callback, Swift's
trust evaluators and delegates, Node's host name check and its process-wide switch. Beside each, the nearest shape
that must not be reported. Invented text only."""
import unittest

import _util  # noqa: F401  (puts scripts/ on the path)
from jh_core import source_from_text
from jh_rules import ScanOptions, scan_sources


def found(name, text):
    """(line, severity) of each JH105 finding on one invented file."""
    sf = source_from_text(name, "/fixture/" + name, text)
    return sorted((f.line, f.severity) for f in scan_sources([sf], ScanOptions(rule_ids={"JH105"})).findings)


class CurlAndOpenSSL(unittest.TestCase):

    def test_curl_checks_off(self):
        self.assertEqual(found("src/fetch.c", "void f(CURL *c) {\n  curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 0L);\n"
                                              "  curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 0);\n}\n"),
                         [(2, "major"), (3, "major")])
        self.assertEqual(found("src/fetch.cpp", "curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, false);\n"), [(1, "major")])
        self.assertEqual(found("app/feed.php", "<?php\ncurl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);\n"
                                               "curl_setopt_array($ch, [CURLOPT_SSL_VERIFYHOST => 0]);\n"),
                         [(2, "major"), (3, "major")])
        self.assertEqual(found("app/fetch.py", "c.setopt(pycurl.SSL_VERIFYPEER, 0)\n"), [(1, "major")])

    def test_curl_checks_on(self):
        self.assertEqual(found("src/fetch.c", "curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 1L);\n"
                                              "curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 2L);\n"), [])
        self.assertEqual(found("app/feed.php", "<?php\ncurl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);\n"), [])

    def test_openssl_client(self):
        self.assertEqual(found("src/tls.c", "SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());\n"
                                            "SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);\n"), [(2, "major")])
        self.assertEqual(found("src/tls.cpp", "ssl::context ctx(ssl::context::tls_client);\n"
                                              "ctx.set_verify_mode(ssl::verify_none);\n"), [(2, "major")])
        self.assertEqual(found("src/tls.cpp", "socket.setPeerVerifyMode(QSslSocket::VerifyNone);\n"
                                              "reply->ignoreSslErrors();\n"), [(1, "major"), (2, "major")])
        self.assertEqual(found("src/get.cpp", "auto r = cpr::Get(cpr::Url{url}, cpr::VerifySsl{false});\n"),
                         [(1, "major")])

    def test_a_server_asks_no_client_for_a_certificate(self):
        # the server's default: not asking connecting clients for a certificate is not a hole
        self.assertEqual(found("src/srv.c", "SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());\n"
                                            "SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);\n"), [])
        self.assertEqual(found("src/srv.cpp", "ssl::context ctx(ssl::context::tls_server);\n"
                                              "ctx.set_verify_mode(ssl::verify_none);\n"), [])
        self.assertEqual(found("src/srv.cpp", "socket->setPeerVerifyMode(QSslSocket::VerifyNone);\n"
                                              "socket->startServerEncryption();\n"), [])

    def test_checks_kept(self):
        self.assertEqual(found("src/tls.c", "SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);\n"), [])
        self.assertEqual(found("src/tls.cpp", "ctx.set_verify_mode(ssl::verify_peer);\n"
                                              "reply->ignoreSslErrors(expected);\n"), [])


class Ruby(unittest.TestCase):

    def test_verify_none(self):
        self.assertEqual(found("app/client.rb", "http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n"
                                                "Net::HTTP.start(h, 443, use_ssl: true, verify_mode: OpenSSL::SSL::VERIFY_NONE)\n"),
                         [(1, "major"), (2, "major")])

    def test_compared_or_a_server(self):
        self.assertEqual(found("app/client.rb", "warn 'insecure' if http.verify_mode == OpenSSL::SSL::VERIFY_NONE\n"), [])
        # the expected value in a test's assertion, not a setting
        self.assertEqual(found("spec/ssl_spec.rb", "expect(http.verify_mode).to eq(OpenSSL::SSL::VERIFY_NONE)\n"
                                                   "assert_equal OpenSSL::SSL::VERIFY_NONE, http.verify_mode\n"
                                                   "http.verify_mode = OpenSSL::SSL::VERIFY_NONE\n"), [(3, "major")])
        self.assertEqual(found("app/server.rb", "server = WEBrick::HTTPServer.new(SSLEnable: true,\n"
                                                "  SSLVerifyClient: OpenSSL::SSL::VERIFY_NONE)\n"), [])

    def test_client_switches(self):
        self.assertEqual(found("app/crm.rb", "conn = Faraday.new(url: base, ssl: { verify: false })\n"
                                             "RestClient::Request.execute(method: :get, url: u, verify_ssl: false)\n"
                                             "self.class.get('/quote', query: q, verify: false)\n"),
                         [(1, "major"), (2, "major"), (3, "major")])

    def test_verify_false_elsewhere(self):
        # `verify: false` on a call that is not an HTTP client's is that call's own flag
        self.assertEqual(found("app/sign.rb", "token = Signer.decode(raw, verify: false)\n"), [])
        self.assertEqual(found("app/crm.rb", "conn = Faraday.new(url: base, ssl: { ca_file: path })\n"), [])


class PHP(unittest.TestCase):

    def test_string_keys(self):
        self.assertEqual(found("app/Api.php", "<?php\n$c = new Client(['base_uri' => $u, 'verify' => false]);\n"
                                              "wp_remote_get($u, ['sslverify' => false]);\n"
                                              "stream_context_create(['ssl' => ['verify_peer' => false]]);\n"
                                              "return Http::withoutVerifying()->get($u);\n"),
                         [(2, "major"), (3, "major"), (4, "major"), (5, "major")])

    def test_the_same_words_in_a_message(self):
        self.assertEqual(found("app/Api.php", "<?php\nthrow new Exception(\"do not pass 'verify' => false here\");\n"
                                              "$c = new Client(['verify' => '/etc/ssl/ca.pem']);\n"), [])


class JavaAndKotlin(unittest.TestCase):

    def test_trust_all(self):
        self.assertEqual(found("src/main/java/a/Http.java",
                               "SSLContext c = SSLContextBuilder.create().loadTrustMaterial(null, new TrustAllStrategy()).build();\n"
                               "b.setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE);\n"
                               "SslContextBuilder.forClient().trustManager(InsecureTrustManagerFactory.INSTANCE);\n"
                               "conn.setHostnameVerifier((hostname, session) -> true);\n"),
                         [(1, "major"), (2, "major"), (3, "major"), (4, "major")])
        self.assertEqual(found("app/src/main/java/a/Http.kt",
                               "HttpsURLConnection.setDefaultHostnameVerifier { _, _ -> true }\n"
                               "builder.hostnameVerifier { _, _ -> true }\n"), [(1, "major"), (2, "major")])

    def test_empty_check_server_trusted(self):
        java = ("class T implements X509TrustManager {\n"
                "    public void checkServerTrusted(X509Certificate[] chain, String authType) {\n"
                "    }\n"
                "    public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {}\n"
                "}\n")
        self.assertEqual(found("src/main/java/a/T.java", java), [(2, "major")])
        kotlin = ("val tm = object : X509TrustManager {\n"
                  "    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}\n"
                  "    override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()\n"
                  "}\n")
        self.assertEqual(found("app/src/main/java/a/T.kt", kotlin), [(2, "major")])
        self.assertEqual(found("src/main/java/a/V.java",
                               "public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {}\n"),
                         [(1, "major")])
        self.assertEqual(found("app/src/main/java/a/U.kt",
                               "override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) = Unit\n"),
                         [(1, "major")])

    def test_a_trust_manager_that_checks(self):
        java = ("public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {\n"
                "    delegate.checkServerTrusted(chain, authType);\n"
                "}\n")
        self.assertEqual(found("src/main/java/a/Pinned.java", java), [])
        self.assertEqual(found("app/src/main/java/a/P.kt",
                               "override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {\n"
                               "    pinned.checkServerTrusted(chain, authType)\n}\n"), [])

    def test_verifier_that_checks(self):
        self.assertEqual(found("src/main/java/a/Http.java",
                               "conn.setHostnameVerifier((hostname, session) -> hostname.equals(expected));\n"), [])
        self.assertEqual(found("app/src/main/java/a/Http.kt",
                               "builder.hostnameVerifier { hostname, _ -> hostname == expected }\n"), [])

    def test_android_proceeds_past_ssl_errors(self):
        kotlin = ("override fun onReceivedSslError(view: WebView?, handler: SslErrorHandler?, error: SslError?) {\n"
                  "    handler?.proceed()\n"
                  "}\n")
        self.assertEqual(found("app/src/main/java/a/Web.kt", kotlin), [(2, "major")])
        self.assertEqual(found("app/src/main/java/a/Chain.kt", "fun intercept(chain: Chain) = chain.proceed()\n"), [])


class DartSwiftNode(unittest.TestCase):

    def test_dart_callback(self):
        self.assertEqual(found("lib/api.dart", "final c = HttpClient()\n"
                                               "  ..badCertificateCallback = (cert, host, port) => true;\n"),
                         [(2, "major")])
        self.assertEqual(found("lib/api.dart", "client.badCertificateCallback = (cert, host, port) => host == pinnedHost;\n"),
                         [(1, "minor")])
        self.assertEqual(found("lib/api.dart", "client.badCertificateCallback = (cert, host, port) => false;\n"), [])

    def test_swift(self):
        self.assertEqual(found("Sources/App/Api.swift",
                               "let e: [String: ServerTrustEvaluating] = [\"api\": DisabledTrustEvaluator()]\n"
                               "tls.certificateVerification = .none\n"), [(1, "major"), (2, "major")])
        delegate = ("func urlSession(_ s: URLSession, didReceive c: URLAuthenticationChallenge,\n"
                    "                completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {\n"
                    "    guard let trust = c.protectionSpace.serverTrust else { return }\n"
                    "    completionHandler(.useCredential, URLCredential(trust: trust))\n"
                    "}\n")
        self.assertEqual(found("Sources/App/Delegate.swift", delegate), [(4, "major")])
        checked = delegate.replace("    completionHandler(.useCredential",
                                   "    guard SecTrustEvaluateWithError(trust, nil) else { return }\n"
                                   "    completionHandler(.useCredential")
        self.assertEqual(found("Sources/App/Delegate.swift", checked), [])
        self.assertEqual(found("Sources/App/Api.swift", "tls.certificateVerification = .fullVerification\n"), [])

    def test_node(self):
        self.assertEqual(found("src/agent.ts", "export const a = new https.Agent({ ca, checkServerIdentity: () => undefined });\n"
                                               "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\n"
                                               "const env = { 'NODE_TLS_REJECT_UNAUTHORIZED': \"0\" };\n"),
                         [(1, "major"), (2, "major"), (3, "major")])
        self.assertEqual(found("src/agent.ts", "const a = new https.Agent({ checkServerIdentity: (host, cert) => pin(host, cert) });\n"),
                         [])
        self.assertEqual(found("src/agent.js", "console.warn('never set NODE_TLS_REJECT_UNAUTHORIZED = \"0\"');\n"
                                               "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '1';\n"), [])

    def test_go_assignment(self):
        self.assertEqual(found("internal/x/c.go", "cfg.InsecureSkipVerify = true\n"), [(1, "major")])
        self.assertEqual(found("internal/x/c.go", "cfg.InsecureSkipVerify = false\n"), [])


if __name__ == "__main__":
    unittest.main()
