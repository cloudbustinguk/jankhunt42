"""JH115 in the languages the recall benchmark found it did not read (references/recall.md). A call that turns a
token's check off or accepts one with no signature is critical, as the rule is; a call whose only job is to read
the claims without checking them is minor, as JavaScript's jwt.decode already is. Beside each, the checking form
that must stay quiet, and the decode that is the first step of a check (jwt-cpp). Hand-decoding the payload with
base64 is not read: nothing shows whether the claims are trusted or shown. Invented text only."""
import unittest

import _util  # noqa: F401  (puts scripts/ on the path)
from jh_core import source_from_text
from jh_rules import ScanOptions, scan_sources


def found(name, text):
    """(line, severity) of each JH115 finding on one invented file."""
    sf = source_from_text(name, "/fixture/" + name, text)
    return sorted((f.line, f.severity) for f in scan_sources([sf], ScanOptions(rule_ids={"JH115"})).findings)


class TurnedOff(unittest.TestCase):

    def test_none_later_in_a_list(self):
        self.assertEqual(found("app/auth.py", "claims = jwt.decode(\n    token,\n    key,\n    algorithms=[\"HS256\", \"none\"],\n)\n"),
                         [(4, "critical")])
        self.assertEqual(found("app/auth.py", "claims = jwt.decode(token, key, algorithms=[\"HS256\"])\n"), [])

    def test_ruby(self):
        self.assertEqual(found("app/controllers/api_controller.rb",
                               "payload, _ = JWT.decode(token, nil, false)\n"
                               "body = JWT.decode(token, SECRET, false)[0]\n"
                               "x = JWT.decode(token, @secret, true, algorithms: %w[HS256 none]).first\n"
                               "@claims = JSON::JWT.decode(raw, :skip_verification)\n"),
                         [(1, "critical"), (2, "critical"), (3, "critical"), (4, "critical")])
        self.assertEqual(found("app/controllers/api_controller.rb",
                               "x = JWT.decode(token, @secret, true, algorithms: ['HS256']).first\n"), [])

    def test_jvm(self):
        self.assertEqual(found("src/main/java/a/Auth.java",
                               "JWTVerifier v = JWT.require(Algorithm.none()).build();\n"
                               "Jwt<Header, Claims> j = Jwts.parser().parseClaimsJwt(unsigned);\n"),
                         [(1, "critical"), (2, "critical")])
        self.assertEqual(found("src/main/java/a/Auth.java",
                               "JWTVerifier v = JWT.require(Algorithm.HMAC256(secret)).build();\n"
                               "Jws<Claims> j = Jwts.parserBuilder().setSigningKey(k).build().parseClaimsJws(token);\n"), [])

    def test_js_csharp_go_swift(self):
        self.assertEqual(found("src/auth.ts", "const { payload } = UnsecuredJWT.decode(token);\n"), [(1, "critical")])
        self.assertEqual(found("Auth/Tokens.cs", "var json = JwtBuilder.Create().DoNotVerifySignature().Decode(token);\n"),
                         [(1, "critical")])
        self.assertEqual(found("internal/auth/key.go", "\treturn jwt.UnsafeAllowNoneSignatureType, nil\n"), [(1, "critical")])
        self.assertEqual(found("Sources/App/configure.swift", "app.jwt.signers.use(.unsecuredNone)\n"), [(1, "critical")])
        self.assertEqual(found("Auth/Tokens.cs", "var json = decoder.Decode(token, key, verify: false);\n"),
                         [(1, "critical")])

    def test_a_flag_of_the_same_name_elsewhere(self):
        # verify: false given to another call: a domain check, a file copy
        self.assertEqual(found("Domains/Manage.cs", "return await ChangeAsync(tenantId, domain, request, verify: false);\n"
                                                    "await CopyThenPublishAsync(source, target, verify: false, ct);\n"), [])
        # a status named unverified, and JWTKit's read that names what it reads as
        self.assertEqual(found("Sources/App/Signing.swift", "return .unverified(path)\n"
                                                           "verifyCompanion: { _ in .unverified(\"/target\") }\n"), [])
        self.assertEqual(found("Sources/App/Me.swift", "let p = try await keys.unverified(token, as: Session.self)\n"),
                         [(1, "minor")])

    def test_c_and_cpp(self):
        self.assertEqual(found("src/auth.c", "if (jwt_decode(&jwt, header + 7, NULL, 0) != 0) return -1;\n"), [(1, "critical")])
        self.assertEqual(found("src/auth.c", "if (jwt_decode(&jwt, header + 7, key, key_len) != 0) return -1;\n"), [])
        self.assertEqual(found("src/auth.cpp",
                               "auto v = jwt::verify().allow_algorithm(jwt::algorithm::none{});\n"
                               "auto o = jwt::decode(token, algorithms({\"HS256\"}), secret(key), verify(false));\n"),
                         [(1, "critical"), (2, "critical")])
        # jwt-cpp decodes first and checks after: the decode alone is not reported
        self.assertEqual(found("src/auth.cpp",
                               "auto decoded = jwt::decode(token);\n"
                               "jwt::verify().allow_algorithm(jwt::algorithm::hs256{secret}).verify(decoded);\n"), [])


class ReadsWithoutChecking(unittest.TestCase):

    def test_in_test_code_it_still_says_what_it_is(self):
        # a read in a test keeps its own message, with the test note after it: it turns no check off
        sf = source_from_text("tests/Api.Tests/AuthTests.cs", "/fixture/tests/Api.Tests/AuthTests.cs",
                              "var jwt = new JwtSecurityTokenHandler().ReadJwtToken(response.AccessToken);\n")
        (f,) = [f for f in scan_sources([sf], ScanOptions(rule_ids={"JH115"})).findings]
        self.assertEqual((f.severity, f.confidence), ("minor", "low"))
        self.assertTrue(f.message.startswith("This reads a token's claims without checking its signature"), f.message)
        self.assertTrue(f.message.endswith("It is in test code, where it is usually test data."), f.message)
        self.assertNotIn("Disabling", f.message)

    def test_minor(self):
        self.assertEqual(found("app/auth.py", "claims = jwt.get_unverified_claims(token)\n"), [(1, "minor")])
        self.assertEqual(found("src/me.js", "const claims = jwtDecode(token);\n"), [(1, "minor")])
        self.assertEqual(found("src/main/java/a/Me.java", "DecodedJWT jwt = JWT.decode(token);\n"), [(1, "minor")])
        self.assertEqual(found("Auth/Me.cs", "var jwt = new JwtSecurityTokenHandler().ReadJwtToken(token);\n"), [(1, "minor")])
        self.assertEqual(found("internal/auth/me.go", "_, _, err := jwt.NewParser().ParseUnverified(raw, claims)\n"),
                         [(1, "minor")])
        self.assertEqual(found("Sources/App/Me.swift", "let jwt = try decode(jwt: token)\n"), [(1, "minor")])
        self.assertEqual(found("lib/me.dart", "final claims = JwtDecoder.decode(token);\n"), [(1, "minor")])
        self.assertEqual(found("src/me.rs", "let t: Token<Header, Claims, _> = Token::parse_unverified(raw)?;\n"),
                         [(1, "minor")])

    def test_checking_forms_quiet(self):
        self.assertEqual(found("src/me.js", "const claims = jwt.verify(token, secret, { algorithms: ['HS256'] });\n"), [])
        self.assertEqual(found("src/main/java/a/Me.java", "DecodedJWT jwt = verifier.verify(token);\n"), [])
        self.assertEqual(found("Auth/Me.cs", "var p = handler.ValidateToken(token, parameters, out var validated);\n"), [])
        self.assertEqual(found("internal/auth/me.go", "tok, err := jwt.ParseWithClaims(raw, claims, keyFunc)\n"), [])
        self.assertEqual(found("Sources/App/Me.swift", "let p = try req.jwt.verify(as: SessionPayload.self)\n"), [])
        self.assertEqual(found("lib/me.dart", "final jwt = JWT.verify(token, SecretKey(secret));\n"), [])


if __name__ == "__main__":
    unittest.main()
