"""What each rule reports in C#, Python, JavaScript/TypeScript and Rust: for each language and rule, the standard idiom
a reviewer expects reported, and beside it the nearest harmless shape that must not be reported at that level.
Invented text only."""
import contextlib
import unittest

import _util  # noqa: F401  (puts scripts/ on the path)
from jh_core import source_from_text
from jh_rules import ScanOptions, scan_sources


@contextlib.contextmanager
def switched_on(name, module="jh_checks"):
    """A withdrawn reading (a False switch in jh_checks or jh_rules) turned on for one test, so its code stays tested."""
    import importlib
    mod = importlib.import_module(module)
    was = getattr(mod, name)
    setattr(mod, name, True)
    try:
        yield
    finally:
        setattr(mod, name, was)


def found(rule, name, text):
    """(line, severity) of each finding of one rule on one invented file."""
    sf = source_from_text(name, "/fixture/" + name, text)
    return sorted((f.line, f.severity) for f in scan_sources([sf], ScanOptions(rule_ids={rule})).findings
                  if f.rule == rule)


def messages(rule, name, text):
    sf = source_from_text(name, "/fixture/" + name, text)
    return [f.message for f in scan_sources([sf], ScanOptions(rule_ids={rule})).findings if f.rule == rule]


def fn(body, head="fn handler(host: &str, name: &str, id: i64, pool: &Pool, conn: &Connection)"):
    """A Rust function around body; body's first line is line 2."""
    return "%s {\n%s}\n" % (head, "".join("    %s\n" % line for line in body.split("\n")))


class Rust(unittest.TestCase):
    def rs(self, rule, body, name="src/lib.rs"):
        return found(rule, name, fn(body))

    # JH103: a shell started with a command string. Withdrawn before release (RUST_JH103): nothing reported by default
    def test_jh103_withdrawn(self):
        for body in ('Command::new("sh").arg("-c").arg(format!("ping -c 1 {}", host)).output()?;',
                     'std::process::Command::new("cmd").args(["/c", "start", url]).spawn()?;',
                     'Command::new("sh").arg("-c").arg("ls -la | wc -l").output()?;'):
            with self.subTest(body=body):
                self.assertEqual(self.rs("JH103", body), [])

    def test_jh103_shell_command(self):
        with switched_on("RUST_JH103", "jh_rules"):
            self._jh103_shell_command()

    def test_jh103_no_shell_or_a_fixed_command(self):
        with switched_on("RUST_JH103", "jh_rules"):
            self._jh103_no_shell_or_a_fixed_command()

    def _jh103_shell_command(self):
        for body in ('Command::new("sh").arg("-c").arg(format!("ping -c 1 {}", host)).output()?;',
                     'std::process::Command::new("bash").args(["-c", &cmd]).status()?;',
                     'tokio::process::Command::new("cmd").arg("/C").arg(format!("ping {host}")).spawn()?;',
                     'Command::new("/bin/sh")\n    .arg("-c")\n    .arg(format!("tar xf {}", name))\n    .output()?;'):
            with self.subTest(body=body):
                self.assertEqual(self.rs("JH103", body), [(2, "major")])

    def _jh103_no_shell_or_a_fixed_command(self):
        for body in ('Command::new("git").args(["status"]).output()?;',
                     'Command::new("ping").arg("-c").arg("1").arg(host).output()?;',
                     'Command::new(&program).args(&args).status()?;', 'Command::new("bash").arg("deploy.sh").status()?;'):
            with self.subTest(body=body):
                self.assertEqual(self.rs("JH103", body), [])
        for body in ('Command::new("sh").arg("-c").arg("ls -la | wc -l").output()?;',
                     'Command::new("sh").arg("-c").arg(format!("uptime")).output()?;'):
            with self.subTest(body=body):
                self.assertEqual(self.rs("JH103", body), [(2, "minor")])
        self.assertEqual(self.rs("JH103", 'Command::new("sh").arg("-c").args(rest).output()?;'), [(2, "minor")])

    # JH104: SQL built with format! was withdrawn before release (most sampled findings were wrong)
    def test_jh104_sql_from_format_withdrawn(self):
        for body in ('sqlx::query(&format!("SELECT * FROM users WHERE name = \'{}\'", name)).execute(pool).await?;',
                     'conn.execute(&format!("DELETE FROM users WHERE id = {}", id), [])?;',
                     'diesel::sql_query(format!("UPDATE users SET name = \'{name}\' WHERE id = 1")).execute(c)?;',
                     'client.query(&format!("SELECT * FROM t WHERE a = {}", name), &[]).await?;',
                     'let q = format!("SELECT * FROM {} WHERE id = {}", TABLE, id);'):
            with self.subTest(body=body):
                self.assertEqual(self.rs("JH104", body), [])

    def test_jh104_format_of_fixed_text(self):
        for body in ('let q = format!("SELECT * FROM {} WHERE id = $1", TABLE);',
                     'let q = format!("SELECT * FROM {} WHERE id = ?", "users");',
                     'let table = "users";\nlet q = format!("SELECT * FROM {table} WHERE id = $1");',
                     'let table: &str = "users";\nsqlx::query(&format!("DELETE FROM {} WHERE id = $1", table))\n    .bind(id)\n    .execute(pool)\n    .await?;',
                     'sqlx::query("SELECT * FROM users WHERE id = $1").bind(id).fetch_one(pool).await?;'):
            with self.subTest(body=body):
                self.assertEqual(self.rs("JH104", body), [])

    # JH105: certificate checks switched off
    def test_jh105_tls(self):
        for body in ('let c = reqwest::Client::builder().danger_accept_invalid_certs(true).build()?;',
                     'let c = native_tls::TlsConnector::builder().danger_accept_invalid_hostnames(true).build()?;',
                     'builder.set_verify(SslVerifyMode::NONE);'):
            with self.subTest(body=body):
                self.assertEqual(self.rs("JH105", body), [(2, "major")])
        self.assertEqual(self.rs("JH105", 'let cfg = ClientConfig::builder().dangerous().with_custom_certificate_verifier(v);'),
                         [(2, "minor")])
        for body in ('let c = reqwest::Client::builder().danger_accept_invalid_certs(false).build()?;',
                     'builder.set_verify(SslVerifyMode::PEER);',
                     'let cfg = ClientConfig::builder().with_root_certificates(roots).with_no_client_auth();'):
            with self.subTest(body=body):
                self.assertEqual(self.rs("JH105", body), [])

    # JH107: a weak digest is major only where the code names a security use; ciphers keep their level
    def test_jh107_weak_digest_named_for_security(self):
        for text in ('fn store(password: &str) {\n    let h = md5::compute(password.as_bytes());\n}\n',
                     'fn sign_body(body: &[u8]) {\n    let mut h = Sha1::new();\n}\n',
                     'fn f(b: &[u8]) {\n    let session_id = md5::compute(b);\n}\n',
                     'fn f(b: &[u8]) {\n    let api_key = b;\n    let d = Md5::digest(b);\n}\n'):
            with self.subTest(text=text):
                self.assertEqual([s for _, s in found("JH107", "src/lib.rs", text)], ["major"])

    def test_jh107_weak_digest_with_no_stated_use_is_minor(self):
        for text in ('fn etag_of(body: &[u8]) -> String {\n    format!("{:x}", md5::compute(body))\n}\n',
                     'fn f(url: &str) {\n    let cache_key = Sha1::digest(url.as_bytes());\n}\n',
                     'fn f(data: &[u8]) {\n    let id = &format!("{:x}", md5::compute(data))[..8];\n}\n',
                     'fn f(file: &[u8]) {\n    let checksum = md5::compute(file);\n}\n',
                     'fn f(b: &[u8]) {\n    // the password store hashes elsewhere\n    let d = md5::compute(b);\n}\n',
                     'fn f(b: &[u8]) {\n    let label = "token";\n    let d = md5::compute(b);\n}\n'):
            with self.subTest(text=text):
                found_ = found("JH107", "src/lib.rs", text)
                self.assertEqual([s for _, s in found_], ["minor"])
        self.assertIn("not fit for passwords or signatures",
                      messages("JH107", "src/lib.rs", 'fn f(b: &[u8]) {\n    let d = md5::compute(b);\n}\n')[0])

    def test_jh107_ciphers_keep_their_level(self):
        for body in ('let c = Cipher::des_ecb();', 'let c = Cipher::aes_128_ecb();', 'let k = des::Des::new(&key);'):
            with self.subTest(body=body):
                self.assertEqual(self.rs("JH107", body), [(2, "major")])
        self.assertEqual(self.rs("JH107", 'let d = sha2::Sha256::digest(data);'), [])

    def test_jh109_cors(self):
        for body in ('let app = Router::new().layer(tower_http::cors::CorsLayer::permissive());',
                     'let cors = CorsLayer::new().allow_origin(Any);',
                     'let cors = actix_cors::Cors::default().allow_any_origin().send_wildcard();'):
            with self.subTest(body=body):
                self.assertEqual(self.rs("JH109", body), [(2, "minor")])    # no credentials: browsers send no cookies
        for body in ('let cors = CorsLayer::very_permissive();', 'let cors = Cors::permissive();',
                     'let cors = CorsLayer::new().allow_origin(Any).allow_credentials(true);'):
            with self.subTest(body=body):
                self.assertEqual(self.rs("JH109", body), [(2, "major")])
        self.assertEqual(self.rs("JH109", 'let cors = CorsLayer::new().allow_origin(["https://app.example".parse()?]);'),
                         [])

    # JH110: world-writable mode
    def test_jh110_permissions(self):
        for body in ('fs::set_permissions(p, fs::Permissions::from_mode(0o777))?;', 'perms.set_mode(0o666);',
                     'fs::set_permissions(p, Permissions::from_mode(0o2777))?;'):
            with self.subTest(body=body):
                self.assertEqual(self.rs("JH110", body), [(2, "major")])
        for body in ('fs::set_permissions(p, Permissions::from_mode(0o644))?;', 'perms.set_mode(0o750);',
                     'let f = OpenOptions::new().create(true).mode(0o666).open(p)?;'):
            with self.subTest(body=body):
                self.assertEqual(self.rs("JH110", body), [])

    # JH115: JWT signature not checked
    def test_jh115_jwt(self):
        for body in ('let mut v = Validation::default();\nv.insecure_disable_signature_validation();',
                     'let t = jsonwebtoken::dangerous_insecure_decode::<Claims>(token)?;'):
            with self.subTest(body=body):
                self.assertEqual([s for _, s in self.rs("JH115", body)], ["critical"])
        for body in ('let v = Validation::new(Algorithm::HS256);', 'let header = decode_header(token)?;'):
            with self.subTest(body=body):
                self.assertEqual(self.rs("JH115", body), [])

    # JH116: listening on every interface. Rust's own forms (a tuple, SocketAddr from [0, 0, 0, 0], the unspecified
    # address constants) were withdrawn before release; an address string is read as in every language
    def test_jh116_bind(self):
        self.assertEqual(self.rs("JH116", 'let l = TcpListener::bind("0.0.0.0:3000").await?;'), [(2, "info")])
        for body in ('HttpServer::new(|| App::new()).bind("127.0.0.1:8080")?.run().await',
                     'HttpServer::new(|| App::new()).bind(("0.0.0.0", 8080))?.run().await',
                     'let addr = SocketAddr::from(([0, 0, 0, 0], 3000));',
                     'warp::serve(routes).run(([0, 0, 0, 0], 3030)).await;',
                     'let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);',
                     'let addr = SocketAddr::from(([127, 0, 0, 1], 3000));', 'let mask = [0, 0, 0, 0];'):
            with self.subTest(body=body):
                self.assertEqual(self.rs("JH116", body), [])

    # JH201: an error arm that does nothing. Withdrawn before release (RUST_JH201): nothing is reported by default
    def test_jh201_empty_error_arm_withdrawn(self):
        for body in ('match db.insert(row) {\n    Ok(_) => {}\n    Err(_) => {}\n}', 'if let Err(_) = db.insert(row) {}'):
            with self.subTest(body=body):
                self.assertEqual(self.rs("JH201", body), [])

    def test_jh201_withdrawn_keeps_the_catch_reading_of_4_23_3(self):
        # 4.23.3 read a Rust file by the `catch` reading; withdrawing the error-arm reading must not take that away:
        # an empty catch in JavaScript a raw string holds (a script run through osascript) is still reported
        text = ('const SCRIPT: &str = r#"\nfunction run(argv) {\n  try { app.delete(item(argv[0])); } catch (e) {}\n'
                '  return "ok";\n}\n"#;\n')
        self.assertEqual([line for line, _ in found("JH201", "src/script.rs", text)], [3])

    def test_jh201_empty_error_arm(self):
        with switched_on("RUST_JH201"):
            self._empty_error_arm()

    def _empty_error_arm(self):
        for body in ('match db.insert(row) {\n    Ok(_) => {}\n    Err(_) => {}\n}',
                     'match save(&row) {\n    Ok(v) => v,\n    Err(e) => (),\n}',
                     'if let Err(_) = db.insert(row) {}',
                     'match db.insert(row) {\n    Ok(_) => {}\n    Err(_) => {\n    }\n}'):
            with self.subTest(body=body):
                self.assertEqual([s for _, s in self.rs("JH201", body)], ["major"])
        self.assertEqual([s for _, s in self.rs("JH201", 'match fs::remove_file(tmp) {\n    Ok(_) => {}\n    Err(_) => {}\n}')],
                         ["minor"])
        for body in ('match db.insert(row) {\n    Ok(_) => {}\n    Err(e) => { log::warn!("insert failed: {e}"); }\n}',
                     'match db.insert(row) {\n    Ok(_) => {}\n    Err(e) => return Err(e.into()),\n}',
                     'if let Err(e) = db.insert(row) {\n    tracing::error!(%e, "insert");\n}',
                     'let _ = tx.send(msg);'):
            with self.subTest(body=body):
                self.assertEqual(self.rs("JH201", body), [])


def method(body):
    """A C# method around body; body's first line is line 3."""
    return ("class Handler {\n    public void Run(string host, string name, int id, SqlConnection conn) {\n%s    }\n}\n"
            % "".join("        %s\n" % line for line in body.split("\n")))


class _CSharpTestsOn:
    """JH502 in C# is withdrawn (jh_checks.CSHARP_JH502); these tests keep its code tested for a later release."""

    def setUp(self):
        import jh_checks
        self._was = jh_checks.CSHARP_JH502
        jh_checks.CSHARP_JH502 = True

    def tearDown(self):
        import jh_checks
        jh_checks.CSHARP_JH502 = self._was


class CSharp(_CSharpTestsOn, unittest.TestCase):
    def cs(self, rule, body, name="Handler.cs"):
        return found(rule, name, method(body))

    # JH103: a shell started with a command string
    def test_jh103_shell_command(self):
        for body in ('Process.Start("cmd.exe", "/c ping " + host);',
                     'var psi = new ProcessStartInfo("/bin/sh", $"-c \\"ping -c 1 {host}\\"");',
                     'var psi = new ProcessStartInfo { FileName = "powershell", Arguments = "-Command " + name };',
                     'Process.Start("bash", $"-c \\"tar xf {name}\\"");'):
            with self.subTest(body=body):
                self.assertEqual(self.cs("JH103", body), [(3, "major")])

    def test_jh103_no_shell_or_a_fixed_command(self):
        for body in ('Process.Start("git", "status");', 'var psi = new ProcessStartInfo("dotnet", "build " + name);',
                     'Process.Start(psi);', 'Process.Start("notepad.exe", path);',
                     'Process.Start("ping", "-c 1 " + host);', 'Process.Start("bash", "deploy.sh " + name);'):
            with self.subTest(body=body):
                self.assertEqual(self.cs("JH103", body), [])
        self.assertEqual(self.cs("JH103", 'Process.Start("cmd.exe", "/c dir");'), [(3, "minor")])

    # JH104 and JH139: SQL built from values; fixed text is not reported
    def test_jh104_concatenation(self):
        self.assertEqual(self.cs("JH104", 'var cmd = new SqlCommand("SELECT * FROM users WHERE name = \'" + name + "\'", conn);'),
                         [(3, "major")])
        for body in ('var table = "users";\nvar cmd = new SqlCommand("SELECT * FROM " + table + " WHERE id = @id", conn);',
                     'const string Table = "users";\nvar cmd = new SqlCommand("DELETE FROM " + Table + " WHERE id = @id", conn);'):
            with self.subTest(body=body):
                self.assertEqual(self.cs("JH104", body), [])

    def test_jh139_interpolation(self):
        self.assertEqual(self.cs("JH139", 'var cmd = new SqlCommand($"SELECT * FROM users WHERE name = \'{name}\'", conn);'),
                         [(3, "major")])
        for body in ('var table = "users";\nvar cmd = new SqlCommand($"SELECT * FROM {table} WHERE id = @id", conn);',
                     'var order = id > 0 ? "ASC" : "DESC";\ndb.Users.FromSqlRaw($"SELECT * FROM users ORDER BY name {order}");'):
            with self.subTest(body=body):
                self.assertEqual(self.cs("JH139", body), [])

    # JH107: a weak digest is major only where the code names a security use; ciphers keep their level
    def test_jh107_weak_digest_named_for_security(self):
        for text in ('class A {\n    public byte[] HashPassword(string p) {\n        using var md5 = MD5.Create();\n'
                     '        return md5.ComputeHash(Encoding.UTF8.GetBytes(p));\n    }\n}\n',
                     'class A {\n    public byte[] F(byte[] token) {\n        return SHA1.HashData(token);\n    }\n}\n',
                     'class A {\n    public void F(byte[] b) {\n        var signature = new MD5CryptoServiceProvider().ComputeHash(b);\n    }\n}\n'):
            with self.subTest(text=text):
                self.assertEqual([s for _, s in found("JH107", "A.cs", text)], ["major"])

    def test_jh107_weak_digest_with_no_stated_use_is_minor(self):
        for body in ('var etag = Convert.ToHexString(MD5.HashData(bytes));', 'string cacheKey = Convert.ToHexString(SHA1.HashData(url));',
                     'using var md5 = MD5.Create();', 'var id = Convert.ToHexString(MD5.HashData(bytes))[..8];',
                     'var checksum = SHA1.HashData(File.ReadAllBytes(path));',
                     'var note = "token";\nvar d = MD5.HashData(bytes);'):
            with self.subTest(body=body):
                self.assertEqual([s for _, s in self.cs("JH107", body)], ["minor"])

    def test_jh107_ciphers_and_signature_hash_names_keep_their_level(self):
        for body in ('var des = DES.Create();', 'aes.Mode = CipherMode.ECB;',
                     'var kdf = new Rfc2898DeriveBytes(password, salt, 1000, HashAlgorithmName.SHA1);'):
            with self.subTest(body=body):
                self.assertEqual(self.cs("JH107", body), [(3, "major")])
        for body in ('var h = SHA256.HashData(bytes);', 'aes.Mode = CipherMode.CBC;'):
            with self.subTest(body=body):
                self.assertEqual(self.cs("JH107", body), [])

    def test_jh115_jwt(self):
        for body in ('var p = new TokenValidationParameters { RequireSignedTokens = false };',
                     'p.SignatureValidator = (token, parameters) => new JwtSecurityToken(token);',
                     'p.SignatureValidator = delegate (string t, TokenValidationParameters v) { return new JwtSecurityToken(t); };'):
            with self.subTest(body=body):
                self.assertEqual([s for _, s in self.cs("JH115", body)], ["critical"])
        for body in ('var p = new TokenValidationParameters { RequireSignedTokens = true, ValidateIssuerSigningKey = true };',
                     'var p = new TokenValidationParameters { ValidateLifetime = false };'):
            with self.subTest(body=body):
                self.assertEqual(self.cs("JH115", body), [])

    # JH118: C#'s XML settings were withdrawn before release (most sampled findings were wrong)
    def test_jh118_xml_withdrawn(self):
        for body in ('var s = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse };',
                     'var d = new XmlDocument { XmlResolver = new XmlUrlResolver() };', 'settings.ProhibitDtd = false;',
                     'var s = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit };',
                     'var d = new XmlDocument { XmlResolver = null };'):
            with self.subTest(body=body):
                self.assertEqual(self.cs("JH118", body), [])

    # JH109: CORS open to every origin
    def test_jh109_cors(self):
        self.assertEqual(self.cs("JH109", 'o.AddDefaultPolicy(p => p.AllowAnyOrigin().AllowAnyHeader().AllowAnyMethod());'),
                         [(3, "minor")])
        self.assertEqual(self.cs("JH109", 'o.AddPolicy("x", p => p.SetIsOriginAllowed(_ => true).AllowCredentials());'),
                         [(3, "major")])
        self.assertEqual(self.cs("JH109", 'o.AddDefaultPolicy(p => p.WithOrigins("https://app.example").AllowAnyHeader());'),
                         [])

    # JH110: a Unix mode that lets others write
    def test_jh110_permissions(self):
        self.assertEqual(self.cs("JH110", 'File.SetUnixFileMode(p, UnixFileMode.UserRead | UnixFileMode.OtherWrite);'),
                         [(3, "major")])
        self.assertEqual(self.cs("JH110", 'File.SetUnixFileMode(p, UnixFileMode.UserRead | UnixFileMode.UserWrite);'), [])
        self.assertEqual(self.cs("JH110", 'File.SetUnixFileMode(p, UnixFileMode.UserRead | UnixFileMode.OtherRead);'), [])


    FACT = "public class T {\n    [Fact]\n    public %s\n}\n"

    def no_assertion(self, method, path="tests/OrderTests.cs"):
        return found("JH502", path, self.FACT % method)

    def test_jh502_checks_a_substitute_or_a_strict_mock_makes(self):
        for body in ("await _uow.Received(1).SaveChangesAsync(token);", "_uow.DidNotReceive().Save();",
                     "_uow.ReceivedWithAnyArgs().Save(0);", "_uow.DidNotReceiveWithAnyArgs().Save(0);",
                     "Received.InOrder(() => { _uow.Save(); });",
                     "var next = new Mock<INext>(MockBehavior.Strict);\n        Go(next.Object);",
                     "Mockery_VerifyAllExpectationsHaveBeenMet();", "Expect.Once.On(_uow).Method(\"Save\");",
                     "Law<Order>.assert(o);"):
            with self.subTest(body):
                self.assertEqual(self.no_assertion("void Saves() {\n        Act();\n        %s\n    }" % body), [])
        # a property or a call that only has the word in it
        for body in ("var n = order.Received;", "Receive(1);", "var b = MockBehavior.Loose;",
                     # a strict mock that is set up may be called: nothing says that it was
                     "var next = new Mock<INext>(MockBehavior.Strict);\n        next.Setup(n => n.Go()).Returns(1);\n        Go(next.Object);"):
            with self.subTest(body):
                self.assertEqual(self.no_assertion("void Saves() {\n        %s\n    }" % body), [(3, "minor")])

    def test_jh502_an_expected_exception_through_shouldly(self):
        for body in ("Should.Throw<DomainError>(() => Make(5001));", "await Should.ThrowAsync<DomainError>(() => MakeAsync());",
                     "Should.NotThrow(() => Make(1));"):
            with self.subTest(body):
                self.assertEqual(self.no_assertion("void Limits() {\n        %s\n    }" % body), [])
        self.assertEqual(self.no_assertion("void Limits() {\n        var s = ShouldRetry(1);\n    }"), [(3, "minor")])

    def test_jh502_an_expression_bodied_test(self):
        self.assertEqual(self.no_assertion("void Limits() =>\n        Should.Throw<DomainError>(() => Make(5001));"), [])
        self.assertEqual(self.no_assertion("Task Limits() => new GeneratorTest { Source = S }.ExpectDiagnostic(D).RunAsync();"), [])
        # its body ends at its own ; and the next method's assertion is not read into it
        two = ("void Limits() =>\n        Make(5001);\n\n    [Fact]\n    public void Other() {\n        Assert.True(Make(1));\n    }")
        self.assertEqual(self.no_assertion(two), [(3, "minor")])

    def test_jh502_an_http_call_that_must_end_in_one_status(self):
        self.assertEqual(self.no_assertion("async Task Me() {\n        await client.GetAndEnsureUnauthorizedAsync(\"/me\");\n    }"), [])
        self.assertEqual(self.no_assertion("async Task Me() {\n        (await client.GetAsync(\"/me\")).EnsureSuccessStatusCode();\n    }"), [])
        self.assertEqual(self.no_assertion("async Task Me() {\n        await db.EnsureCreatedAsync();\n    }"), [(3, "minor")])

    SIBLING = ("\n\n    [Fact]\n    public void Add_RejectsNull() {\n"
               "        Assert.Throws<ArgumentException>(() => queue.Add(null));\n    }")

    def test_jh502_a_test_that_says_nothing_must_be_thrown(self):
        # the test says so, and the same file's tests show that the call can throw
        for name in ("Add_DoesNotThrowOnDuplicate", "Add_WithNoHandlers_IsNoOp", "Add_MissingFile_DoesNothing",
                     "AddingManyShouldNotCrash", "Should_not_throw_exception_when_name_is_null", "Adds_Without_Exception",
                     "Add_AcceptsEmptyKeys", "AllowsNestedAdd"):
            with self.subTest(name):
                test = "void %s() {\n        queue.Add(1);\n    }" % name
                self.assertEqual(self.no_assertion(test + self.SIBLING), [])
                self.assertEqual(self.no_assertion(test), [(3, "minor")])        # its word alone is not enough
        for comment in ("// must not throw", "// Act & Assert (should not throw)", "// Act/Assert.", "// Does not throw.",
                        "/* no exception here */"):
            with self.subTest(comment):
                test = "void Adds() {\n        %s\n        queue.Add(1);\n    }" % comment
                self.assertEqual(self.no_assertion(test + self.SIBLING), [])
                self.assertEqual(self.no_assertion(test), [(3, "minor")])

    def test_jh502_what_does_not_make_a_must_not_throw_test(self):
        # a name or a comment that says something else, beside the same sibling
        for name in ("Add_KeepsTheFirst", "NoOptionsGiven", "Nothing_Is_Lost", "Adds_NotNull", "Add_ReturnsTrue"):
            with self.subTest(name):
                self.assertEqual(self.no_assertion("void %s() {\n        queue.Add(1);\n    }" % name + self.SIBLING),
                                 [(3, "minor")])
        self.assertEqual(self.no_assertion("void Adds() {\n        // Assert\n        queue.Add(1);\n    }" + self.SIBLING),
                         [(3, "minor")])
        # the call is commented out; the call is another one than the file shows throwing
        self.assertEqual(self.no_assertion("void Add_DoesNotThrow() {\n        // queue.Add(1);\n    }" + self.SIBLING),
                         [(3, "minor")])
        self.assertEqual(self.no_assertion("void Add_DoesNotThrow() {\n        queue.Push(1);\n    }" + self.SIBLING),
                         [(3, "minor")])

    # C# strings that run over lines: what they hold is no code
    def test_a_verbatim_string_does_not_end_a_test_early(self):
        body = ('void Reads() {\n        string json = @"{\n  ""id"": 1, // not a comment\n  ""path"": ""C:\\""\n}";\n'
                '        var o = Parse(json);\n        Assert.Equal(1, o.Id);\n    }')
        self.assertEqual(self.no_assertion(body), [])
        self.assertEqual(self.no_assertion(body.replace("Assert.Equal(1, o.Id);", "Log(o);")), [(3, "minor")])
        # an assertion written inside the string is text
        self.assertEqual(self.no_assertion('void Reads() {\n        var s = @"\n  Assert.True(x);\n";\n        Log(s);\n    }'),
                         [(3, "minor")])

    def test_a_raw_string_does_not_end_a_test_early(self):
        body = ('void Reads() {\n        var json = """\n            { "id": 1 }\n            }}\n            """;\n'
                '        Assert.Equal(1, Parse(json).Id);\n    }')
        self.assertEqual(self.no_assertion(body), [])
        self.assertEqual(self.no_assertion(body.replace("Assert.Equal(1, Parse(json).Id);", "Log(json);")), [(3, "minor")])

    def test_csharp_string_views(self):
        from jh_core import sanitize
        code, nocomment, comments = sanitize('var a = @"x ""{"" \\"; // c\nvar b = @"{\n// in\n}"; var c = """ } """; var d = "y";\n'
                                             'var e = @"""q"""; var f = 1;\n', "csharp")
        self.assertEqual(code[0].rstrip(), 'var a = @"         ";')
        self.assertEqual(comments[0], "// c")
        self.assertEqual([code[1], code[2].strip(), code[3]], ['var b = @" ', "", ' "; var c =          ; var d = " ";'])
        self.assertEqual(comments[2], "")
        self.assertIn("// in", nocomment[2])
        self.assertEqual(code[4], 'var e = @"     "; var f = 1;')           # verbatim, not a raw string

    def test_csharp_interpolated_verbatim_string(self):
        from jh_core import sanitize
        code = sanitize('var s = $@"\nSELECT ""Id"" {{x}}\n{(only ? "AND \\"M\\"" : Empty)}\nUNION {name}"; var t = 1;\n', "csharp")[0]
        self.assertEqual(code[1].strip(), "")                                # text, the doubled braces included
        self.assertEqual(code[2].strip(), '(only ? "         " : Empty)')     # the value is code; its string is a string
        self.assertEqual(code[3], '       name "; var t = 1;')

    def test_jh139_sql_in_a_string_over_several_lines(self):
        head = "class R {\n    void F(IDbConnection connection, string name, bool only) {\n"
        dynamic = head + ('        connection.Execute($@"\nSELECT ""Id"" FROM ""Books""\n'
                          '{(only ? "AND \\"Seen\\" = true" : string.Empty)}\nWHERE ""Name"" = \'{name}\'");\n    }\n}\n')
        self.assertEqual([s for _, s in found("JH139", "src/R.cs", dynamic)], ["major"])
        fixed = head + '        connection.Execute(@"\nSELECT ""Id"" FROM ""Books""\nWHERE ""Name"" = @name", new { name });\n    }\n}\n'
        self.assertEqual(found("JH139", "src/R.cs", fixed), [])

    def test_jh502_more_ways_to_assert(self):
        for body in ("error.ShouldBeOfType<AnyError>();", "A.CallTo(() => _r.Save(1)).MustHaveHappened();",
                     "A.CallTo(() => _r.Save(1)).MustNotHaveHappened();", "A.CallTo(() => _r.Save(1)).MustHaveHappenedOnceExactly();"):
            with self.subTest(body):
                self.assertEqual(self.no_assertion("void Saves() {\n        %s\n    }" % body), [])


def jsfn(body, head="export async function handler(req, res, host, name, row, token, pw, file) {"):
    """A JS/TS function around body; body's first line is line 2."""
    return "%s\n%s}\n" % (head, "".join("  %s\n" % line for line in body.split("\n")))


class JavaScript(unittest.TestCase):
    def js(self, rule, body, name="src/handler.ts", top=""):
        return found(rule, name, top + jsfn(body))

    # JH103: exec imported by name, given a command built from a value
    def test_jh103_exec_by_name(self):
        for top in ('const { exec } = require("child_process");\n', "import { exec } from 'node:child_process';\n",
                    "import { exec as run } from 'child_process';\n", "import * as cp from 'child_process';\n",
                    'const { exec } = require("child_process");\nconst execAsync = util.promisify(exec);\n'):
            call = {"import { exec as run } from 'child_process';\n": "run", "import * as cp from 'child_process';\n": "cp.exec"}
            name = call.get(top, "execAsync" if "promisify" in top else "exec")
            with self.subTest(top=top):
                found_ = self.js("JH103", "%s(`ping -c 1 ${host}`);" % name, top=top)
                self.assertEqual([s for _, s in found_], ["major"])

    def test_jh103_an_exec_of_another_module_beside_a_renamed_one(self):
        top = "import { exec as run } from 'child_process';\nimport { exec } from './db';\n"
        self.assertEqual(self.js("JH103", "exec(`select ${host}`);", top=top), [])
        self.assertEqual([s for _, s in self.js("JH103", "run(`ping ${host}`);", top=top)], ["major"])

    def test_jh103_not_child_process_or_fixed(self):
        top = 'const { exec, execFile } = require("child_process");\n'
        self.assertEqual(self.js("JH103", 'execFile("git", ["status"]);', top=top), [])
        self.assertEqual([s for _, s in self.js("JH103", 'exec("git status");', top=top)], ["minor"])
        self.assertEqual(self.js("JH103", 'const m = /x/.exec(name);\ndb.exec(`SELECT 1`);'), [])
        self.assertEqual(self.js("JH103", 'const m = /x/.exec(name);\ndb.exec(`DELETE FROM t WHERE id = ${name}`);', top=top),
                         [])
        self.assertEqual(self.js("JH103", 'exec(`ping ${host}`);', top="import { exec } from './runner';\n"), [])

    # JH107: a weak digest is major only where the code names a security use; ciphers keep their level
    def test_jh107_weak_digest_named_for_security(self):
        for text in ('export function hashPassword(pw) {\n  return crypto.createHash("md5").update(pw).digest("hex");\n}\n',
                     "export function f(body) {\n  const signature = createHash('sha1').update(body).digest('hex');\n}\n",
                     'export function f(req) {\n  const sessionToken = req.cookies.sid;\n  return createHash("md5").update(sessionToken);\n}\n'):
            with self.subTest(text=text):
                self.assertEqual([s for _, s in found("JH107", "src/h.ts", text)], ["major"])

    def test_jh107_weak_digest_with_no_stated_use_is_minor(self):
        for text in ('export function etagOf(file) {\n  return createHash("md5").update(file).digest("hex");\n}\n',
                     'export function f(url) {\n  const cacheKey = createHash("sha1").update(url).digest("hex");\n}\n',
                     'export function f(data) {\n  const id = createHash("md5").update(data).digest("hex").slice(0, 8);\n}\n',
                     'export function f(buf) {\n  const checksum = crypto.createHash("md5").update(buf).digest("hex");\n}\n',
                     'export function f(buf) {\n  // not for the password\n  return createHash("md5").update(buf).digest("hex");\n}\n',
                     'export function f(buf) {\n  log("hashing the token");\n  return createHash("md5").update(buf).digest("hex");\n}\n'):
            with self.subTest(text=text):
                self.assertEqual([s for _, s in found("JH107", "src/h.ts", text)], ["minor"])

    def test_jh107_ciphers_keep_their_level(self):
        for body in ('const c = crypto.createCipheriv("des-ecb", key, null);', "const c = createCipheriv('aes-128-ecb', key, null);",
                     "const c = createCipheriv('rc4', key, '');"):
            with self.subTest(body=body):
                self.assertEqual([s for _, s in self.js("JH107", body)], ["major"])
        for body in ('const h = createHash("sha256").update(pw).digest("hex");', "const c = createCipheriv('aes-256-gcm', key, iv);",
                     'const help = "use createHash(\'md5\') only for etags";'):
            with self.subTest(body=body):
                self.assertEqual(self.js("JH107", body), [])

    def test_jh115_jwt(self):
        for body in ('return jwt.verify(token, "", { algorithms: ["none"] });',
                     "return jwt.verify(token, key, { algorithms: ['HS256', 'none'] });"):
            with self.subTest(body=body):
                self.assertEqual([s for _, s in self.js("JH115", body)], ["critical"])
        self.assertEqual([s for _, s in self.js("JH115", 'const claims = jwt.decode(req.headers.authorization.split(" ")[1]);')],
                         ["minor"])
        self.assertEqual(self.js("JH115", 'return jwt.verify(token, key, { algorithms: ["HS256"] });'), [])
        self.assertEqual(found("JH115", "auth.py", 'def f(token, key):\n    return jwt.decode(token, key, algorithms=["HS256"])\n'),
                         [])

    # JH201: a promise whose error is dropped. Withdrawn before release (PROMISE_JH201): nothing reported by default
    def test_jh201_promise_catch_withdrawn(self):
        for body in ("db.insert(row).catch(() => {});", "await saveOrder(row).catch(function () {});",
                     "const data = await res.json().catch(() => null);"):
            with self.subTest(body=body):
                self.assertEqual(self.js("JH201", body), [])

    def test_jh201_promise_catch(self):
        with switched_on("PROMISE_JH201"):
            self._promise_catch()

    def _promise_catch(self):
        for body in ("db.insert(row).catch(() => {});", "await saveOrder(row).catch(function () {});",
                     "db.insert(row)\n  .then(done)\n  .catch(_ => undefined);"):
            with self.subTest(body=body):
                self.assertEqual([s for _, s in self.js("JH201", body)], ["minor"])
        self.assertEqual([s for _, s in self.js("JH201", "fs.promises.unlink(file).catch(() => {});")], ["minor"])
        # nor is it raised by what the next line says
        self.assertEqual([s for _, s in self.js("JH201", "await revoke(token).catch(() => undefined);\nreturn { ok: true };")],
                         ["minor"])
        for body in ("db.insert(row).catch((e) => logger.warn(e));", "db.insert(row).catch(handleError);",
                     "db.insert(row).catch((e) => { throw new AppError(e); });"):
            with self.subTest(body=body):
                self.assertEqual(self.js("JH201", body), [])

    # JH108: JavaScript has no single debug-mode switch, so the rule no longer names it
    def test_jh108_not_for_javascript(self):
        self.assertEqual(self.js("JH108", "const debug = true;\napp.listen(3000);", name="src/server.js"), [])
        from jh_rules import RULES
        self.assertEqual(next(r for r in RULES if r.id == "JH108").langs, ("python",))


class Python(unittest.TestCase):
    # JH130: Django's ALLOWED_HOSTS
    def test_jh130_wildcard_hosts(self):
        for text in ('ALLOWED_HOSTS = ["*"]\n', "ALLOWED_HOSTS = ['app.example.com', '*']\n", "ALLOWED_HOSTS = ('*',)\n",
                     "ALLOWED_HOSTS: list[str] = ['*']\n"):
            with self.subTest(text=text):
                self.assertEqual(found("JH130", "app/settings.py", text), [(1, "major")])
        for text in ('ALLOWED_HOSTS = ["app.example.com", ".example.com"]\n',
                     'HELP = "set ALLOWED_HOSTS = [\'*\'] only in development"\n', "ALLOWED_HOSTS = []\n"):
            with self.subTest(text=text):
                self.assertEqual(found("JH130", "app/settings.py", text), [])

    # JH118: XML parsers called through the name they are imported under
    def test_jh118_aliases(self):
        for head, call in (("import xml.etree.ElementTree as ET", "ET.fromstring(body)"),
                           ("from xml.etree import ElementTree as ET", "ET.parse(path)"),
                           ("from lxml import etree", "etree.fromstring(body, etree.XMLParser(resolve_entities=True))"),
                           ("from xml.dom import minidom", "minidom.parseString(body)"),
                           ("from xml.etree.ElementTree import fromstring", "fromstring(body)"),
                           ("import xml.sax as sax", "sax.parseString(body, handler)")):
            with self.subTest(head=head):
                text = "%s\n\n\ndef read(body, path, handler):\n    return %s\n" % (head, call)
                self.assertEqual(found("JH118", "app/feed.py", text), [(5, "minor")])
        for head, call in (("from defusedxml import ElementTree as ET", "ET.fromstring(body)"),
                           ("import defusedxml.minidom as minidom", "minidom.parseString(body)"),
                           ("import json as ET", "ET.loads(body)")):
            with self.subTest(head=head):
                text = "%s\n\n\ndef read(body):\n    return %s\n" % (head, call)
                self.assertEqual(found("JH118", "app/feed.py", text), [])

    # JH109: Flask-CORS open to every origin
    def test_jh109_flask_cors(self):
        head = "from flask_cors import CORS\n"
        self.assertEqual(found("JH109", "app/web.py", head + 'CORS(app, origins="*", supports_credentials=True)\n'),
                         [(2, "major")])
        for line in ('CORS(app, origins="*")\n', "CORS(app)\n", 'CORS(app, resources={r"/api/*": {"origins": "*"}})\n'):
            with self.subTest(line=line):
                self.assertEqual(found("JH109", "app/web.py", head + line), [(2, "minor")])
        self.assertEqual(found("JH109", "app/web.py", head + 'CORS(app, origins=["https://app.example"])\n'), [])
        self.assertEqual(found("JH109", "app/web.py", "from mylib import CORS\nCORS(app)\n"), [])

    # JH122: the argument-list form of a privileged container run
    def test_jh122_argument_list(self):
        text = 'import subprocess\n\n\ndef run(image):\n    subprocess.run(["docker", "run", "--privileged", image], check=True, timeout=60)\n'
        self.assertEqual(found("JH122", "ops/run.py", text), [(5, "major")])
        self.assertEqual(found("JH122", "ops/run.py", text.replace('"--privileged"', '"--rm"')), [])


class TestRules(unittest.TestCase):
    """JH501 (skipped test), JH502 (test without assertions) and JH504 (tautological assertion) in C# and Rust."""

    CS = "public class CalcTests {\n    %s\n    public void Adds() {\n        %s\n    }\n}\n"

    def test_jh501_csharp_and_rust_skips(self):
        for attr in ('[Fact(Skip = "flaky on CI")]', '[Theory(DisplayName = "x", Skip = "later")]', '[Ignore("broken")]',
                     '[Test, Ignore("broken")]'):
            with self.subTest(attr=attr):
                self.assertEqual(found("JH501", "tests/CalcTests.cs", self.CS % (attr, "Assert.Equal(3, 1 + 2);")),
                                 [(2, "info")])
        for attr in ("[Fact]", '[Fact(DisplayName = "adds")]', "[Theory]", "[TestMethod]"):
            with self.subTest(attr=attr):
                self.assertEqual(found("JH501", "tests/CalcTests.cs", self.CS % (attr, "Assert.Equal(3, 1 + 2);")), [])
        # Rust's #[ignore] was withdrawn before release: about half the sampled findings were tests the project
        # runs on purpose with --ignored
        rust = "#[test]\n#[ignore]\nfn slow() {\n    assert_eq!(add(1, 2), 3);\n}\n"
        for body in (rust, rust.replace("#[ignore]", '#[ignore = "needs a database"]'), rust.replace("#[ignore]\n", "")):
            with self.subTest(body=body):
                self.assertEqual(found("JH501", "tests/calc.rs", body), [])

    def test_jh502_xunit_nunit_mstest(self):
        import jh_checks
        was, jh_checks.CSHARP_JH502 = jh_checks.CSHARP_JH502, True
        self.addCleanup(setattr, jh_checks, "CSHARP_JH502", was)
        for attr in ("[Fact]", "[Theory]", "[Test]", "[TestMethod]", "[TestCase(1, 2)]"):
            with self.subTest(attr=attr):
                self.assertEqual(found("JH502", "tests/CalcTests.cs", self.CS % (attr, "var r = Add(1, 2);")), [(3, "minor")])
        for body in ("Assert.Equal(3, Add(1, 2));", "Add(1, 2).Should().Be(3);", "mock.Verify(m => m.Save(), Times.Once());",
                     "Assert.Throws<ArgumentException>(() => Add(-1, 2));", "ClassicAssert.AreEqual(3, Add(1, 2));"):
            with self.subTest(body=body):
                self.assertEqual(found("JH502", "tests/CalcTests.cs", self.CS % ("[Fact]", body)), [])
        self.assertEqual(found("JH502", "tests/CalcTests.cs", self.CS % ('[Fact(Skip = "later")]', "var r = Add(1, 2);")), [])

    def test_jh504_constant_assertions(self):
        for body in ("Assert.True(true);", "Assert.IsTrue(true);", "Assert.False(false);", "Assert.That(true);"):
            with self.subTest(body=body):
                self.assertEqual(found("JH504", "tests/CalcTests.cs", self.CS % ("[Fact]", body)), [(4, "minor")])
        for body in ("Assert.True(result.Ok);", "Assert.True(Add(1, 2) == 3);", "Assert.False(list.Any());"):
            with self.subTest(body=body):
                self.assertEqual(found("JH504", "tests/CalcTests.cs", self.CS % ("[Fact]", body)), [])
        for line in ("assert!(true);", 'assert!(true, "always");', "assert!(!false);", "assert_eq!(true, true);"):
            with self.subTest(line=line):
                self.assertEqual(found("JH504", "tests/calc.rs", "#[test]\nfn t() {\n    %s\n}\n" % line), [(3, "minor")])
        for line in ("assert!(v.is_empty());", "assert_eq!(add(1, 2), 3);", "assert!(ok);"):
            with self.subTest(line=line):
                self.assertEqual(found("JH504", "tests/calc.rs", "#[test]\nfn t() {\n    %s\n}\n" % line), [])


def found_in(files, rule, path):
    """(line, severity) of one rule's findings in one file of several invented ones, scanned together."""
    sources = [source_from_text(rel, "/fixture/" + rel, text) for rel, text in files.items()]
    return sorted((f.line, f.severity) for f in scan_sources(sources, ScanOptions(rule_ids={rule})).findings
                  if f.rule == rule and f.path == path)


class CSharpJH502Withdrawn(unittest.TestCase):
    def test_csharp_tests_are_not_read_by_default(self):
        test = "public class T {\n    [Fact]\n    public void Places() {\n        Log(1);\n    }\n}\n"
        self.assertEqual(found("JH502", "tests/OrderTests.cs", test), [])
        # nor are C# helpers collected for other languages' tests
        files = {"tests/Support/Checks.cs": "public static class Checks {\n    public static void confirm_placed(int o) {\n"
                                            "        Assert.True(o > 0);\n    }\n}\n",
                 "tests/test_order.py": "def test_places():\n    confirm_placed(1)\n"}
        self.assertEqual(found_in(files, "JH502", "tests/test_order.py"), [(1, "minor")])


class CSharpTestHelpers(_CSharpTestsOn, unittest.TestCase):
    """JH502 in C#: a test that calls a helper which asserts, in its own file or another of the test project (a base
    class, a static helper class, an extension method), asserts through it."""

    TEST = "public class OrderTests : TestBase {\n    [Fact]\n    public void Places() {\n        var o = Place();\n        %s\n    }\n}\n"
    PATH = "tests/OrderTests.cs"

    def lines(self, call, helpers):
        return found_in(dict({self.PATH: self.TEST % call}, **helpers), "JH502", self.PATH)

    def test_a_helper_that_asserts_counts(self):
        cases = {
            "a base class in another file": ("ExpectPlaced(o);", {"tests/Support/TestBase.cs":
                "public abstract class TestBase {\n    protected void ExpectPlaced(Order o) {\n        Assert.Equal(Status.Placed, o.Status);\n    }\n}\n"}),
            "a static helper class": ("OrderChecks.IsPlaced(o);", {"MyApp.Tests/Helpers/OrderChecks.cs":
                "public static class OrderChecks {\n    public static void IsPlaced(Order o) {\n        o.Status.Should().Be(Status.Placed);\n    }\n}\n"}),
            "an extension method with an expression body": ("o.CheckPlaced();", {"UnitTests/Extensions.cs":
                "public static class OrderExtensions {\n    public static void CheckPlaced(this Order o) => Assert.True(o.Placed);\n}\n"}),
            "a helper that asserts through another helper": ("Confirm(o);", {"tests/Support/TestBase.cs":
                "public abstract class TestBase {\n    protected void Confirm(Order o) {\n        var s = o.Status;\n        CheckStatus(s);\n    }\n"
                "    protected void CheckStatus(Status s) {\n        Assert.Equal(Status.Placed, s);\n    }\n}\n"}),
            "a helper that throws under a checking name": ("VerifyTotals(o);", {"tests/Support/Checks.cs":
                "public static class Checks {\n    public static void VerifyTotals(Order o) {\n        if (o.Total < 0) throw new InvalidOperationException();\n    }\n}\n"}),
            "a helper that throws an assertion": ("Totals(o);", {"tests/Support/Checks.cs":
                "public static class Checks {\n    public static void Totals(Order o) {\n        if (o.Total < 0) throw new AssertionException(\"negative\");\n    }\n}\n"}),
        }
        for what, (call, helpers) in cases.items():
            with self.subTest(what=what):
                self.assertEqual(self.lines(call, helpers), [])

    def test_a_helper_that_does_not_assert_or_is_not_in_a_test_project_does_not(self):
        cases = {
            "a builder": ("var x = Build(o);", {"tests/Support/Builders.cs":
                "public static class Builders {\n    public static Order Build(Order o) {\n        return new Order(o.Id);\n    }\n}\n"}),
            "a helper in application code": ("ConfirmPlaced(o);", {"src/Orders/Checks.cs":
                "public static class Checks {\n    public static void ConfirmPlaced(Order o) {\n        Assert.Equal(1, 1);\n    }\n}\n"}),
            "a helper that throws on a missing file": ("Load(o);", {"tests/Support/Files.cs":
                "public static class Files {\n    public static void Load(Order o) {\n        if (o == null) throw new FileNotFoundException();\n    }\n}\n"}),
            "no helper at all": ("Ship(o);", {}),
        }
        for what, (call, helpers) in cases.items():
            with self.subTest(what=what):
                self.assertEqual(self.lines(call, helpers), [(3, "minor")])

    def test_a_same_named_method_of_the_test_file_takes_the_helpers_place(self):
        test = self.TEST % "ConfirmPlaced(o);"
        test = test[:-2] + "    private void ConfirmPlaced(Order o) {\n        Log(o);\n    }\n}\n"
        files = {self.PATH: test, "tests/Support/TestBase.cs":
                 "public abstract class TestBase {\n    protected void ConfirmPlaced(Order o) {\n        Assert.Equal(Status.Placed, o.Status);\n    }\n}\n"}
        self.assertEqual(found_in(files, "JH502", self.PATH), [(3, "minor")])

    def test_a_helper_of_the_same_file_that_asserts(self):
        test = self.TEST % "ConfirmPlaced(o);"
        test = test[:-2] + "    private void ConfirmPlaced(Order o) {\n        Assert.Equal(Status.Placed, o.Status);\n    }\n}\n"
        self.assertEqual(found_in({self.PATH: test}, "JH502", self.PATH), [])

    def test_helpers_as_dotnet_projects_write_them(self):
        base = "tests/Support/TestBase.cs"
        cases = {
            "a call with type arguments": ("RoundTrip<Order>(o);", {base:
                "public abstract class TestBase {\n    protected void RoundTrip<T>(T o) {\n        Assert.Equal(o, Read(Write(o)));\n    }\n}\n"}),
            "a method without a modifier": ("ConfirmPlaced(o);", {base:
                "public abstract class TestBase {\n    void ConfirmPlaced(Order o) {\n        Assert.True(o.Placed);\n    }\n}\n"}),
            "a signature over several lines": ("ConfirmPlaced(o, 1);", {base:
                "public abstract class TestBase {\n    protected void ConfirmPlaced(\n        Order o,\n        int n)\n    {\n        Assert.True(o.Placed);\n    }\n}\n"}),
            "an overload that passes on to the one that asserts": ("ConfirmPlaced(o);", {base:
                "public abstract class TestBase {\n    protected void ConfirmPlaced(Order o) {\n        ConfirmPlaced(o, 1);\n    }\n"
                "    protected void ConfirmPlaced(Order o, int n) {\n        Assert.True(o.Placed);\n    }\n}\n"}),
            "type arguments that hold type arguments": ("RoundTrip<IList<Order>>(o);", {base:
                "public abstract class TestBase {\n    protected void RoundTrip<T>(T o) {\n        Assert.Equal(o, Read(Write(o)));\n    }\n}\n"}),
            "a helper that passes on to one with an everyday name": ("ConfirmPlaced(o);", {base:
                "public abstract class TestBase {\n    void Test(Order o) {\n        Assert.True(o.Placed);\n    }\n"
                "    void ConfirmPlaced(Order o) =>\n        Test(o);\n}\n"}),
            "a helper with a long name that begins with Assert": ("AssertThePlacedOrderKeepsEveryLineItTookFromTheBasket(o);", {}),
        }
        for label, (call, helpers) in cases.items():
            with self.subTest(label):
                self.assertEqual(self.lines(call, helpers), [])
                self.assertEqual(self.lines("Log(o);", helpers), [(3, "minor")])

    def test_overloads_in_the_test_file_itself(self):
        test = self.TEST % "ConfirmPlaced(o);"
        test = test[:-2] + ("    private void ConfirmPlaced(Order o) {\n        ConfirmPlaced(o, 1);\n    }\n"
                            "    private void ConfirmPlaced(Order o, int n) {\n        Assert.True(o.Placed);\n    }\n}\n")
        self.assertEqual(found_in({self.PATH: test}, "JH502", self.PATH), [])
        # the same name on an object, where the project has an asserting helper of that name: the file's own
        # overloads do not take its place, since one of them asserts
        shared = {"tests/Support/Checks.cs":
                  "public class Checks {\n    public void ConfirmPlaced(Order o) {\n        Assert.True(o.Placed);\n    }\n}\n"}
        on_object = test.replace("ConfirmPlaced(o);\n    }\n    private", "checks.ConfirmPlaced(o);\n    }\n    private", 1)
        self.assertNotEqual(on_object, test)
        self.assertEqual(found_in(dict({self.PATH: on_object}, **shared), "JH502", self.PATH), [])

    def test_another_class_method_of_the_tests_own_name(self):
        shared = {"tests/Support/StorageChecks.cs":
                  "public static class StorageChecks {\n    public static void Places() {\n        Assert.True(Store.Ready);\n    }\n}\n"}
        self.assertEqual(self.lines("StorageChecks.Places();", shared), [])
        self.assertEqual(self.lines("Places();", shared), [(3, "minor")])          # itself: no helper
        self.assertEqual(self.lines("this.Places();", shared), [(3, "minor")])

    def test_a_helper_with_an_everyday_name_counts_only_without_a_receiver(self):
        helpers = {"tests/Support/TestBase.cs":
                   "public abstract class TestBase {\n    protected void Run(Order o) {\n        Assert.True(o.Placed);\n    }\n}\n"}
        for call in ("Run(o);", "this.Run(o);", "base.Run(o);"):
            with self.subTest(call):
                self.assertEqual(self.lines(call, helpers), [])
        for call in ("o.Run(o);", "Engine.Run(o);", "var e = new Run(o);"):
            with self.subTest(call):
                self.assertEqual(self.lines(call, helpers), [(3, "minor")])
        runner = {"tests/Support/SpecRunner.cs":
                  "public static class SpecRunner {\n    public static void Run(Order o) {\n        Assert.True(o.Placed);\n    }\n}\n"}
        self.assertEqual(self.lines("SpecRunner.Run(o);", runner), [])
        self.assertEqual(self.lines("Engine.Run(o);", runner), [(3, "minor")])
        quiet = {"tests/Support/TestBase.cs":
                 "public abstract class TestBase {\n    protected void Run(Order o) {\n        Log(o);\n    }\n}\n"}
        self.assertEqual(self.lines("Run(o);", quiet), [(3, "minor")])

    def test_a_helper_of_the_tests_own_file_however_long_the_file(self):
        import jh_checks
        pad = "    // line\n" * (jh_checks.HELPER_FILE_LINES + 10)        # too long for the project's helper collection
        test = (self.TEST % "ConfirmPlaced(o);")[:-2] + pad + "    private void ConfirmPlaced(Order o) {\n        Assert.True(o.Placed);\n    }\n}\n"
        self.assertEqual(found_in({self.PATH: test}, "JH502", self.PATH), [])
        quiet = test.replace("Assert.True(o.Placed);", "Log(o);")
        self.assertEqual(found_in({self.PATH: quiet}, "JH502", self.PATH), [(3, "minor")])

    def test_a_helper_handed_over_by_its_name(self):
        tail = "    private void Places_Callback() {\n        Assert.True(Store.Ready);\n    }\n    private void Quiet() {\n        Log(1);\n    }\n}\n"
        for call in ("Go(Places_Callback);", "Go(1, Places_Callback);", "Invoke(nameof(Places_Callback), typeof(int));",
                     "Go(this.Places_Callback);"):
            with self.subTest(call):
                self.assertEqual(found_in({self.PATH: (self.TEST % call)[:-2] + tail}, "JH502", self.PATH), [])
        for call in ("Go(Quiet);", "Go(Places_Callbacks);", "var Places_Callback = 1;"):
            with self.subTest(call):
                self.assertEqual(found_in({self.PATH: (self.TEST % call)[:-2] + tail}, "JH502", self.PATH), [(3, "minor")])

    def test_a_declaration_without_a_body_is_no_helper(self):
        helpers = {"tests/Support/IChecks.cs": "public interface IChecks {\n    void ConfirmPlaced(Order o);\n}\n"
                   "public class Other {\n    public void Use() {\n        Assert.True(true);\n    }\n}\n"}
        self.assertEqual(self.lines("ConfirmPlaced(o);", helpers), [(3, "minor")])

    def test_test_project_paths(self):
        import jh_checks
        for rel in ("MyApp.Tests/Helpers/X.cs", "UnitTests/X.cs", "src/IntegrationTests/X.cs", "tests/TestBase.cs",
                    "Support/TestHelpers.cs"):
            with self.subTest(rel=rel):
                self.assertTrue(jh_checks._csharp_test_path(rel))
        for rel in ("src/Contest/X.cs", "src/Attestation.cs", "src/Orders/Checks.cs", "src/Latest/X.cs"):
            with self.subTest(rel=rel):
                self.assertFalse(jh_checks._csharp_test_path(rel))


class PatternsByLanguage(unittest.TestCase):
    """A pattern written for one language's syntax runs only on that language's files (it carries (?#L:...))."""

    def test_a_rust_or_csharp_idiom_in_another_language_is_not_read(self):
        self.assertEqual(found("JH107", "app/h.py", "def f(pw):\n    return md5::compute(pw)\n"), [])
        self.assertEqual(found("JH109", "app/web.py", "def f(p):\n    return p.AllowAnyOrigin()\n"), [])
        self.assertEqual(found("JH115", "app/a.go", "func f() {\n\tv.insecure_disable_signature_validation()\n}\n"), [])
        self.assertEqual(found("JH105", "app/n.py", "def f(b):\n    return b.danger_accept_invalid_certs(true)\n"), [])
        self.assertEqual([s for _, s in found("JH107", "src/h.rs", "fn f(pw: &[u8]) {\n    let d = md5::compute(pw);\n}\n")],
                         ["minor"])


class Java(unittest.TestCase):
    """The view change behind JH107 (strings kept, calls in code only) also lets Java's MessageDigest name be read."""

    def test_jh107_message_digest(self):
        named = 'class A {\n  byte[] hashPassword(byte[] pw) throws Exception {\n    return MessageDigest.getInstance("MD5").digest(pw);\n  }\n}\n'
        self.assertEqual([s for _, s in found("JH107", "A.java", named)], ["major"])
        plain = named.replace("hashPassword", "etagOf")
        self.assertEqual([s for _, s in found("JH107", "A.java", plain)], ["minor"])
        self.assertEqual(found("JH107", "A.java", named.replace('"MD5"', '"SHA-256"')), [])
        kotlin = 'fun cacheKey(b: ByteArray): ByteArray {\n    return MessageDigest.getInstance("SHA-1").digest(b)\n}\n'
        self.assertEqual([s for _, s in found("JH107", "K.kt", kotlin)], ["minor"])
        self.assertEqual([s for _, s in found("JH107", "K.kt", kotlin.replace("cacheKey", "signPayload"))], ["major"])


class WeakDigestsInPython(unittest.TestCase):
    """JH107 in Python reads the same words: major where a security use is named, minor otherwise."""

    def test_both_ways(self):
        major = ('import hashlib\n\n\ndef store(password):\n    return hashlib.md5(password.encode()).hexdigest()\n',
                 'import hashlib\n\n\ndef check_login(user, given):\n    return hashlib.sha1(given).digest()\n',
                 'import hashlib\n\n\ndef f(b):\n    hmac_key = load()\n    return hashlib.md5(b).hexdigest()\n')
        for text in major:
            with self.subTest(text=text):
                self.assertEqual([s for _, s in found("JH107", "app/h.py", text)], ["major"])
        minor = ('import hashlib\n\n\ndef etag(body):\n    return hashlib.md5(body).hexdigest()\n',
                 'import hashlib\n\n\ndef f(url):\n    cache_key = hashlib.sha1(url.encode()).hexdigest()\n',
                 'import hashlib\n\n\ndef f(data):\n    short_id = hashlib.md5(data).hexdigest()[:8]\n',
                 'import hashlib\n\n\ndef f(path):\n    checksum = hashlib.md5(open(path, "rb").read()).hexdigest()\n',
                 'import hashlib\n\n\ndef f(b):\n    # never the password\n    return hashlib.md5(b).hexdigest()\n',
                 'import hashlib\n\n\ndef f(b):\n    print("token")\n    return hashlib.md5(b).hexdigest()\n')
        for text in minor:
            with self.subTest(text=text):
                self.assertEqual([s for _, s in found("JH107", "app/h.py", text)], ["minor"])
        far = 'import hashlib\n\n\ndef f(b):\n    token = 1\n    a = 1\n    c = 1\n    d = 1\n    return hashlib.md5(b).hexdigest()\n'
        self.assertEqual([s for _, s in found("JH107", "app/h.py", far)], ["minor"])     # more than three lines above
        below = 'import hashlib\n\n\ndef f(b):\n    d = hashlib.md5(b).hexdigest()\n    return sign(d)\n'
        self.assertEqual([s for _, s in found("JH107", "app/h.py", below)], ["major"])     # the line below
        named = ('import hashlib\n\n\ndef hash_password(p):\n    a = 1\n    c = 2\n    e = 3\n    g = 4\n'
                 '    return hashlib.md5(p).hexdigest()\n')
        self.assertEqual([s for _, s in found("JH107", "app/h.py", named)], ["major"])     # the function's name
        self.assertEqual([s for _, s in found("JH107", "app/h.py", named.replace("hash_password", "make_etag"))],
                         ["minor"])
        method = ('class A {\n    public byte[] SignPayload(byte[] p) {\n        var a = 1;\n        var c = 2;\n'
                  '        var e = 3;\n        return SHA1.HashData(p);\n    }\n}\n')
        self.assertEqual([s for _, s in found("JH107", "A.cs", method)], ["major"])


if __name__ == "__main__":
    unittest.main()
