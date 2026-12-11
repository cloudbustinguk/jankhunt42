"""JH132 reads configuration a framework compiles into the browser bundle: Angular's environment files, the env block
of the Next.js config, and runtimeConfig.public in the Nuxt config. Beside each, what stays on the server or is
public by design. Invented text only; the key-shaped values are assembled at run time."""
import unittest

import _util  # noqa: F401  (puts scripts/ on the path)
from jh_checks import ANGULAR_ENV_MESSAGE, NEXT_ENV_MESSAGE, NUXT_PUBLIC_MESSAGE, public_env_secret
from jh_core import source_from_text
from jh_rules import RULES, ScanOptions, scan_sources

LIVE = "sk_" + "live_" + "51Qz8Wm3Lx" + "Rt7Vb2Nc9Kd4Hf6Gj1"
PUBLISHABLE = "pk_" + "live_" + "51Qz8Wm3Lx" + "Rt7Vb2Nc9Kd4Hf6Gj1"


def scan(name, text):
    sf = source_from_text(name, "/fixture/" + name, text)
    return scan_sources([sf], ScanOptions(rule_ids={"JH132"})).findings


def lines(name, text):
    return sorted(f.line for f in scan(name, text))


ENV = "src/environments/environment.prod.ts"


class AngularEnvironment(unittest.TestCase):

    def test_a_secret_value_is_reported(self):
        text = ("export const environment = {\n  production: true,\n  stripe: {\n    publishableKey: '%s',\n"
                "    secretKey: '%s',\n  },\n};\n" % (PUBLISHABLE, LIVE))
        self.assertEqual(lines(ENV, text), [5])
        self.assertEqual([f.message for f in scan(ENV, text)], [ANGULAR_ENV_MESSAGE % ("secretKey", "holds a secret value")])

    def test_a_secret_name_with_a_literal(self):
        self.assertEqual(lines(ENV, "export const environment = {\n  clientSecret: 'f3a9c1e7b2d4a6c8e0f1',\n};\n"), [2])
        self.assertEqual(lines("src/environments/environment.ts", "export const environment = {\n"
                               "  openaiApiKey: 'q8Lm2Rt7Vw4Yz8Ac1De6',\n};\n"), [2])

    def test_public_by_design_placeholders_and_references_are_not(self):
        for line in ("  firebase: { apiKey: 'AIzaSyQ8Lm2Rt7Vw4Yz8Ac1De6Fg0Hj5Nk3Pq7S' },",
                     "  publishableKey: '%s'," % PUBLISHABLE,
                     "  password: 'your-password-here',",
                     "  password: '',",
                     "  clientSecret: '${CLIENT_SECRET}',",
                     "  jwtSecret: 'changeme',",
                     "  passwordMinLength: 'twelve-chars',",
                     "  jwtSecret: runtime.jwt,",
                     "  adminPassword: 'password',",
                     "  clientSecret: 'replace-me-in-ci',",
                     "  clientSecret: '<client-secret>',",
                     "  jwtSecret: 'set in the pipeline',"):
            self.assertEqual(lines(ENV, "export const environment = {\n" + line + "\n};\n"), [], line)

    def test_only_the_environment_folder(self):
        self.assertEqual(lines("src/app/config.ts", "export const config = {\n  clientSecret: 'f3a9c1e7b2d4a6c8e0f1',\n};\n"),
                         [])


NEXT = "next.config.js"


class NextConfigEnv(unittest.TestCase):
    """Withdrawn on 11 December (NEXT_ENV_JH132 is False as shipped): switched on here so the code stays tested."""

    def setUp(self):
        import jh_checks
        self._was, jh_checks.NEXT_ENV_JH132 = jh_checks.NEXT_ENV_JH132, True

    def tearDown(self):
        import jh_checks
        jh_checks.NEXT_ENV_JH132 = self._was

    def test_a_secret_name_in_the_env_block(self):
        text = ("const nextConfig = {\n  reactStrictMode: true,\n  env: {\n    APP_VERSION: process.env.npm_package_version,\n"
                "    OPENAI_API_KEY: process.env.OPENAI_API_KEY,\n  },\n};\nmodule.exports = nextConfig;\n")
        self.assertEqual(lines(NEXT, text), [5])
        self.assertEqual([f.message for f in scan(NEXT, text)],
                         [NEXT_ENV_MESSAGE % ("OPENAI_API_KEY", "is named as a secret")])

    def test_a_secret_read_under_another_name(self):
        text = "module.exports = {\n  env: {\n    aiKey: process.env.OPENAI_API_KEY,\n  },\n};\n"
        self.assertEqual(lines("next.config.mjs", text), [3])
        self.assertIn("holds OPENAI_API_KEY, which is named as a secret,", scan("next.config.mjs", text)[0].message)

    def test_one_line_quoted_and_literal(self):
        self.assertEqual(lines(NEXT, "module.exports = { env: { STRIPE_SECRET_KEY: process.env.STRIPE_SECRET_KEY } };\n"),
                         [1])
        self.assertEqual(lines(NEXT, "module.exports = {\n  env: {\n    'NEXTAUTH_SECRET': 'f3a9c1e7b2d4',\n  },\n};\n"), [3])
        self.assertEqual(lines(NEXT, "module.exports = {\n  env: {\n    paymentKey: '%s',\n  },\n};\n" % LIVE), [3])

    def test_a_service_name_does_not_hide_a_secret(self):
        self.assertEqual(lines(NEXT, "module.exports = {\n  env: {\n    GOOGLE_MAPS_SECRET: process.env.GOOGLE_MAPS_SECRET,"
                               "\n  },\n};\n"), [3])

    def test_one_finding_when_both_readings_see_the_line(self):
        text = ("module.exports = {\n  env: {\n    NEXT_PUBLIC_STRIPE_SECRET_KEY: "
                "process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY,\n  },\n};\n")
        self.assertEqual(lines(NEXT, text), [3])
        rule = next(r for r in RULES if r.id == "JH132")      # the check itself, before the scan merges anything
        self.assertEqual([f.line for f in public_env_secret(source_from_text(NEXT, "/fixture/" + NEXT, text), rule)], [3])

    def test_what_stays_on_the_server(self):
        self.assertEqual(lines(NEXT, "module.exports = {\n  serverRuntimeConfig: {\n    STRIPE_SECRET_KEY: "
                               "process.env.STRIPE_SECRET_KEY,\n  },\n  env: {\n    APP_NAME: 'billing',\n  },\n};\n"), [])
        self.assertEqual(lines(NEXT, "module.exports = {\n  env: {\n    flags: { SECRET_KEY: 'x' },\n  },\n};\n"), [])
        self.assertEqual(lines("src/config.js", "module.exports = {\n  env: {\n    OPENAI_API_KEY: "
                               "process.env.OPENAI_API_KEY,\n  },\n};\n"), [])



class NextConfigEnvAsShipped(unittest.TestCase):

    def test_the_env_block_is_not_read(self):
        self.assertEqual(lines(NEXT, "const nextConfig = {\n  env: {\n    OPENAI_API_KEY: process.env.OPENAI_API_KEY,\n"
                               "  },\n};\nmodule.exports = nextConfig;\n"), [])

    def test_a_public_name_is_still_read(self):
        self.assertEqual(lines(NEXT, "module.exports = {\n  env: {\n    NEXT_PUBLIC_STRIPE_SECRET_KEY: "
                               "process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY,\n  },\n};\n"), [3])


NUXT = "nuxt.config.ts"


class NuxtRuntimeConfigPublic(unittest.TestCase):

    def test_a_secret_under_public(self):
        text = ("export default defineNuxtConfig({\n  runtimeConfig: {\n    public: {\n      apiBase: '/api',\n"
                "      supabaseServiceKey: process.env.SUPABASE_SERVICE_ROLE_KEY,\n    },\n  },\n});\n")
        self.assertEqual(lines(NUXT, text), [5])
        self.assertEqual([f.message for f in scan(NUXT, text)],
                         [NUXT_PUBLIC_MESSAGE % ("supabaseServiceKey", "is named as a secret")])

    def test_the_private_part_is_not(self):
        text = ("export default defineNuxtConfig({\n  runtimeConfig: {\n    supabaseServiceKey: "
                "process.env.SUPABASE_SERVICE_ROLE_KEY,\n    stripeSecretKey: '',\n    public: {\n"
                "      supabaseAnonKey: process.env.SUPABASE_ANON_KEY,\n    },\n  },\n});\n")
        self.assertEqual(lines(NUXT, text), [])

    def test_public_elsewhere_is_not(self):
        self.assertEqual(lines(NUXT, "export default defineNuxtConfig({\n  app: {\n    public: {\n"
                               "      stripeSecretKey: 'x',\n    },\n  },\n});\n"), [])


if __name__ == "__main__":
    unittest.main()
