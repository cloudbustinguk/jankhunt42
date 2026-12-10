"""JH134 reads an S3 bucket policy that allows every principal (in jsonencode, a heredoc or a policy document), and
Azure's public storage and open firewall settings in Bicep and ARM templates. Beside each, the nearest shape that is
not public: a Deny statement, a condition on who or where, a named principal, a service other than S3, a public
access block, a setting turned off. Invented text only."""
import unittest

import _util  # noqa: F401  (puts scripts/ on the path)
from jh_checks import S3_PUBLIC_BLOCKED, S3_PUBLIC_READ, S3_PUBLIC_WRITE
from jh_core import source_from_text
from jh_rules import ScanOptions, scan_sources


def scan(name, text):
    sf = source_from_text(name, "/fixture/" + name, text)
    return scan_sources([sf], ScanOptions(rule_ids={"JH134"}, min_severity="info")).findings


def found(name, text):
    return sorted((f.line, f.severity) for f in scan(name, text))


OFF = ('resource "aws_s3_bucket_public_access_block" "b" {\n  bucket = aws_s3_bucket.b.id\n'
       '  block_public_policy = false\n  restrict_public_buckets = false\n}\n')
ON = ('resource "aws_s3_bucket_public_access_block" "b" {\n  bucket = aws_s3_bucket.b.id\n'
      '  block_public_policy = true\n  restrict_public_buckets = true\n}\n')


def policy(statement):
    """A jsonencode bucket policy whose one statement is `statement`; the statement starts on line 4."""
    return ('resource "aws_s3_bucket_policy" "b" {\n  policy = jsonencode({\n    Statement = [\n      {\n'
            + statement + '      }\n    ]\n  })\n}\n')


class S3BucketPolicies(unittest.TestCase):

    def test_public_read(self):
        text = policy('        Effect = "Allow"\n        Principal = "*"\n        Action = "s3:GetObject"\n'
                      '        Resource = "${aws_s3_bucket.b.arn}/*"\n')
        self.assertEqual(found("infra/s3.tf", text + OFF), [(6, "major")])
        self.assertEqual([f.message for f in scan("infra/s3.tf", text)], [S3_PUBLIC_READ])

    def test_public_write(self):
        text = policy('        Effect = "Allow"\n        Principal = "*"\n        Action = ["s3:GetObject", "s3:PutObject"]\n')
        self.assertEqual(found("infra/s3.tf", text), [(6, "critical")])
        self.assertEqual([f.message for f in scan("infra/s3.tf", text)], [S3_PUBLIC_WRITE])
        self.assertEqual(found("infra/s3.tf", policy('        Principal = "*"\n        Action = "s3:*"\n')),
                         [(5, "critical")])

    def test_principal_spellings(self):
        for principal in ('Principal = { AWS = "*" }', 'Principal = { AWS = ["*"] }', '"Principal": "*",'):
            text = policy('        Effect = "Allow"\n        %s\n        Action = "s3:GetObject"\n' % principal)
            self.assertEqual(found("infra/s3.tf", text), [(6, "major")], principal)
        multi = policy('        Effect = "Allow"\n        Principal = {\n          AWS = "*"\n        }\n'
                       '        Action = "s3:GetObject"\n')
        self.assertEqual(found("infra/s3.tf", multi), [(6, "major")])

    def test_heredoc(self):
        text = ('resource "aws_s3_bucket_policy" "b" {\n  policy = <<EOF\n{\n  "Statement": [\n    {\n'
                '      "Effect": "Allow",\n      "Principal": "*",\n      "Action": "s3:GetObject",\n'
                '      "Resource": "arn:aws:s3:::b/*"\n    }\n  ]\n}\nEOF\n}\n')
        self.assertEqual(found("infra/s3.tf", text), [(7, "major")])

    def test_policy_document(self):
        text = ('data "aws_iam_policy_document" "public" {\n  statement {\n    principals {\n      type        = "*"\n'
                '      identifiers = ["*"]\n    }\n    actions   = ["s3:GetObject"]\n    resources = ["arn:aws:s3:::b/*"]\n'
                '  }\n}\n')
        self.assertEqual(found("infra/s3.tf", text), [(3, "major")])
        named = text.replace('type        = "*"', 'type        = "AWS"').replace('["*"]', '["arn:aws:iam::111122223333:root"]')
        self.assertEqual(found("infra/s3.tf", named), [])

    def test_not_public(self):
        for statement in (
                '        Effect      = "Deny"\n        Principal   = "*"\n        Action      = "s3:*"\n',
                '        Effect = "Deny"\n        Principal = "*"\n        Action = "s3:*"\n'
                '        Condition = { Bool = { "aws:SecureTransport" = "false" } }\n',
                '        Effect = "Allow"\n        Principal = "*"\n        Action = "s3:GetObject"\n'
                '        Condition = { StringEquals = { "aws:SourceVpce" = "vpce-0a1b2c3d" } }\n',
                '        Effect = "Allow"\n        Principal = { Service = "cloudfront.amazonaws.com" }\n'
                '        Action = "s3:GetObject"\n',
                '        Effect = "Allow"\n        Principal = "*"\n        Action = "sqs:SendMessage"\n',
                '        Effect = "Allow"\n        NotPrincipal = { AWS = "arn:aws:iam::111122223333:root" }\n'
                '        Principal = "*"\n        Action = "s3:GetObject"\n'):
            self.assertEqual(found("infra/s3.tf", policy(statement)), [], statement)

    def test_a_condition_that_does_not_narrow_who(self):
        text = policy('        Effect = "Allow"\n        Principal = "*"\n        Action = "s3:GetObject"\n'
                      '        Condition = { Bool = { "aws:SecureTransport" = "true" } }\n')
        self.assertEqual(found("infra/s3.tf", text), [(6, "major")])
        before = policy('        Effect = "Allow"\n        Condition = { Bool = { "aws:SecureTransport" = "true" } }\n'
                        '        Principal = "*"\n        Action = "s3:GetObject"\n')
        self.assertEqual(found("infra/s3.tf", before), [(7, "major")])

    def test_a_public_access_block_in_the_file(self):
        text = policy('        Effect = "Allow"\n        Principal = "*"\n        Action = "s3:GetObject"\n') + ON
        self.assertEqual(found("infra/s3.tf", text), [(6, "minor")])
        self.assertEqual([f.message for f in scan("infra/s3.tf", text)], [S3_PUBLIC_BLOCKED])
        self.assertEqual(found("infra/s3.tf", text + OFF), [(6, "major")])


class Bicep(unittest.TestCase):

    def test_settings(self):
        self.assertEqual(found("infra/main.bicep", "properties: {\n  allowBlobPublicAccess: true\n}\n"), [(2, "major")])
        self.assertEqual(found("infra/main.bicep", "properties: {\n  publicAccess: 'Container'\n}\n"), [(2, "major")])
        self.assertEqual(found("infra/main.bicep", "properties: {\n  publicAccess: 'Blob'\n}\n"), [(2, "major")])
        self.assertEqual(found("infra/sql.bicep", "properties: {\n  startIpAddress: '0.0.0.0'\n"
                               "  endIpAddress: '255.255.255.255'\n}\n"), [(3, "major")])

    def test_off_and_commented(self):
        for text in ("properties: {\n  allowBlobPublicAccess: false\n}\n",
                     "properties: {\n  publicAccess: 'None'\n}\n",
                     "properties: {\n  // allowBlobPublicAccess: true\n}\n",
                     "properties: {\n  /* publicAccess: 'Container'\n  */\n}\n",
                     "properties: {\n  uri: 'https://cdn.corp.internal/a' // allowBlobPublicAccess: true\n}\n"):
            self.assertEqual(found("infra/main.bicep", text), [], text)

    def test_a_url_is_not_a_comment(self):
        self.assertEqual(found("infra/main.bicep", "x: 'https://cdn.corp.internal/a'\nallowBlobPublicAccess: true\n"),
                         [(2, "major")])
        self.assertEqual(found("infra/main.bicep", "properties: { uri: 'https://a', allowBlobPublicAccess: true }\n"),
                         [(1, "major")])


ARM = ('{\n  "resources": [\n    {\n      "type": "Microsoft.Storage/storageAccounts",\n      "properties": {\n'
       '        %s\n      }\n    }\n  ]\n}\n')


class ArmTemplates(unittest.TestCase):

    def test_settings(self):
        self.assertEqual(found("infra/azuredeploy.json", ARM % '"allowBlobPublicAccess": true'), [(6, "major")])
        self.assertEqual(found("infra/azuredeploy.json", ARM % '"publicAccess": "Container"'), [(6, "major")])
        self.assertEqual(found("infra/azuredeploy.json", ARM % '"endIpAddress": "255.255.255.255"'), [(6, "major")])

    def test_off_or_not_a_template(self):
        self.assertEqual(found("infra/azuredeploy.json", ARM % '"publicAccess": "None"'), [])
        self.assertEqual(found("infra/azuredeploy.json", ARM % '"allowBlobPublicAccess": false'), [])
        self.assertEqual(found("config/app.json", '{\n  "allowBlobPublicAccess": true\n}\n'), [])


if __name__ == "__main__":
    unittest.main()
