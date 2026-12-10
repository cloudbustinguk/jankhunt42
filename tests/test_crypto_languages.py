"""JH107 in the languages the recall benchmark found it did not read (references/recall.md): PHP, Ruby, Go, C and C++,
Java's DigestUtils and cipher names, CryptoJS, PyCryptodome and cryptography's ECB, DES and RC4, Swift and Dart. A
digest is major only beside a security word (password, token, signature...), otherwise minor, as in every language;
a DES, RC4 or ECB cipher is major. Beside each, a strong algorithm that must not be reported. Invented text only."""
import unittest

import _util  # noqa: F401  (puts scripts/ on the path)
from jh_core import source_from_text
from jh_rules import ScanOptions, scan_sources


def found(name, text):
    """(line, severity) of each JH107 finding on one invented file."""
    sf = source_from_text(name, "/fixture/" + name, text)
    return sorted((f.line, f.severity) for f in scan_sources([sf], ScanOptions(rule_ids={"JH107"})).findings)


class Digests(unittest.TestCase):

    def test_beside_a_security_word_major(self):
        # a security word in the statement, the three lines above or the function's name makes a digest major
        self.assertEqual(found("app/Auth.php", "<?php\n$passwordHash = md5($password);\n"), [(2, "major")])
        self.assertEqual(found("app/Auth.php", "<?php\n$tokenDigest = hash('md5', $token);\n"), [(2, "major")])
        self.assertEqual(found("app/models/user.rb", "self.password_digest = Digest::MD5.hexdigest(salt + password)\n"),
                         [(1, "major")])
        self.assertEqual(found("app/models/user.rb", "sig = OpenSSL::Digest.hexdigest(\"MD5\", secret + path)\n"),
                         [(1, "major")])
        self.assertEqual(found("internal/auth/hash.go", "func hashPassword(password string) [16]byte {\n"
                                                        "\treturn md5.Sum([]byte(password))\n}\n"), [(2, "major")])
        self.assertEqual(found("src/auth.c", "MD5((const unsigned char *)password, strlen(password), digest);\n"),
                         [(1, "major")])
        self.assertEqual(found("src/auth.cpp", "auto passwordHash = QCryptographicHash::hash(password, QCryptographicHash::Md5);\n"),
                         [(1, "major")])
        self.assertEqual(found("src/main/java/a/Users.java", "user.setPasswordHash(DigestUtils.md5DigestAsHex(raw));\n"),
                         [(1, "major")])
        self.assertEqual(found("src/auth.ts", "const passwordHash = CryptoJS.MD5(password).toString();\n"), [(1, "major")])
        self.assertEqual(found("Sources/App/Auth.swift", "let tokenDigest = Insecure.MD5.hash(data: Data(token.utf8))\n"),
                         [(1, "major")])
        self.assertEqual(found("lib/auth.dart", "final passwordHash = md5.convert(utf8.encode(password)).toString();\n"),
                         [(1, "major")])

    def test_with_no_security_word_minor(self):
        self.assertEqual(found("app/Cache.php", "<?php\n$key = sha1($path);\n"), [(2, "minor")])
        self.assertEqual(found("app/models/page.rb", "etag = Digest::SHA1.hexdigest(body)\n"), [(1, "minor")])
        self.assertEqual(found("internal/cache/etag.go", "func etag(b []byte) hash.Hash { return sha1.New() }\n"),
                         [(1, "minor")])
        self.assertEqual(found("src/cache.c", "SHA1(data, len, out);\n"), [(1, "minor")])
        self.assertEqual(found("src/main/java/a/Cache.java", "String key = DigestUtils.sha1Hex(url);\n"), [(1, "minor")])
        self.assertEqual(found("Sources/App/Cache.swift", "_ = CC_SHA1(ptr, len, &out)\n"), [(1, "minor")])

    def test_strong_digests_and_lookalikes(self):
        self.assertEqual(found("app/Auth.php", "<?php\n$h = hash('sha256', $token);\n$x = $this->md5($token);\n"
                                               "$s = password_hash($password, PASSWORD_DEFAULT);\n"
                                               "echo \"use md5() only for cache keys\";\n"), [])
        self.assertEqual(found("app/models/user.rb", "d = Digest::SHA256.hexdigest(token)\n"), [])
        self.assertEqual(found("internal/auth/hash.go", "sum := sha256.Sum256([]byte(token))\n"), [])
        self.assertEqual(found("src/auth.ts", "const h = CryptoJS.SHA256(token).toString();\n"), [])
        self.assertEqual(found("lib/auth.dart", "final h = sha256.convert(utf8.encode(token));\n"), [])

    def test_a_c_macro_that_records_a_digest_hashes_nothing(self):
        # a table of expected image digests, and the macro it is written with: invented names and values
        table = ("#define SHA1(x) \"s:\" #x \"#\"\n#define MD5(x)\t\"m:\" #x \"#\"\n"
                 "IMAGE_LOAD( \"boot.bin\", 0x0000, 0x0800, SUM(1a2b3c4d) SHA1(0123456789abcdef0123456789abcdef01234567) )\n"
                 "IMAGE_LOAD( \"game.bin\", 0x0800, 0x0800, MD5( 0123456789ABCDEF0123456789ABCDEF ) )\n")
        self.assertEqual(found("src/drivers/board.c", table), [])
        # a call that hashes is still read, one argument or three
        self.assertEqual(found("src/auth/token.c", "unsigned char out[20];\nSHA1(buf, len, out);\n"
                                                   "char *h = MD5(name);\nMD5_Init(&ctx);\n"),
                         [(2, "minor"), (3, "minor"), (4, "minor")])


class Ciphers(unittest.TestCase):

    def test_des_rc4_and_ecb(self):
        self.assertEqual(found("src/main/java/a/Box.java", "Cipher a = Cipher.getInstance(\"AES/ECB/PKCS5Padding\");\n"
                                                           "Cipher b = Cipher.getInstance(\"AES\");\n"
                                                           "Cipher c = Cipher.getInstance(\"DESede/CBC/PKCS5Padding\");\n"),
                         [(1, "major"), (2, "major"), (3, "major")])
        self.assertEqual(found("app/Box.php", "<?php\nreturn openssl_encrypt($p, 'AES-128-ECB', $k, OPENSSL_RAW_DATA);\n"),
                         [(2, "major")])
        self.assertEqual(found("app/box.rb", "c = OpenSSL::Cipher.new('des-ede3-cbc')\n"), [(1, "major")])
        self.assertEqual(found("internal/box/box.go", "block, err := des.NewTripleDESCipher(key)\n"), [(1, "major")])
        self.assertEqual(found("src/box.c", "EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, key, NULL);\n"), [(1, "major")])
        self.assertEqual(found("src/box.cpp", "CryptoPP::ECB_Mode<CryptoPP::AES>::Encryption enc;\n"), [(1, "major")])
        self.assertEqual(found("src/box.ts", "const c = CryptoJS.AES.encrypt(p, k, { mode: CryptoJS.mode.ECB });\n"
                                             "const d = CryptoJS.TripleDES.encrypt(p, k);\n"), [(1, "major"), (2, "major")])
        self.assertEqual(found("app/box.py", "c = AES.new(KEY, AES.MODE_ECB)\nd = DES3.new(key, DES3.MODE_CBC, iv)\n"),
                         [(1, "major"), (2, "major")])
        self.assertEqual(found("Sources/App/Box.swift", "let status = CCCrypt(op, CCAlgorithm(kCCAlgorithmDES), opts, k, kl, nil, d, dl, o, ol, &n)\n"),
                         [(1, "major")])
        self.assertEqual(found("lib/box.dart", "final e = Encrypter(AES(key, mode: AESMode.ecb));\n"), [(1, "major")])

    def test_strong_ciphers(self):
        self.assertEqual(found("src/main/java/a/Box.java", "Cipher a = Cipher.getInstance(\"AES/GCM/NoPadding\");\n"), [])
        self.assertEqual(found("app/Box.php", "<?php\nreturn openssl_encrypt($p, 'aes-256-gcm', $k, 0, $iv, $tag);\n"), [])
        self.assertEqual(found("app/box.py", "c = AES.new(KEY, AES.MODE_GCM)\n"), [])
        self.assertEqual(found("lib/box.dart", "final e = Encrypter(AES(key, mode: AESMode.gcm));\n"), [])


if __name__ == "__main__":
    unittest.main()
