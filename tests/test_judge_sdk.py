"""The judge against the real anthropic package, with every request answered by the package's own mock transport.

Skipped when the package is not installed (the suite is stdlib only). To run it, offline, in a throwaway container:
    pip install --target /tmp/site anthropic
    PYTHONPATH=/tmp/site python3 -m unittest discover -s tests -p test_judge_sdk.py
It checks what the stand-in in test_judge.py cannot: that the package accepts the request as the judge builds it,
and that its replies and errors read as the judge expects.
"""
import json
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import jh_judge  # noqa: E402

try:
    import anthropic
    try:
        import httpx2 as httpx                # the package's HTTP library from 2.x
    except ImportError:
        import httpx
except ImportError:
    anthropic = None

DIFF = "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1,1 +1,2 @@\n x = 1\n+print('debug')\n"
ANSWER = {"jank": {"level": "low", "reason": "a debug print left in", "quotes": [
              {"path": "app.py", "side": "added", "line": 2, "text": "print('debug')"}]},
          "risk": {"level": "none", "reason": "nothing", "quotes": []},
          "intent_drift": {"level": "none", "reason": "no stated intent", "quotes": []},
          "human_review_required": {"level": "no", "reason": "small", "quotes": []}}


def message(model, stop="end_turn", text=None, iterations=None, details=None):
    body = {"id": "msg_1", "type": "message", "role": "assistant", "model": model, "stop_reason": stop,
            "stop_sequence": None, "content": [{"type": "thinking", "thinking": "", "signature": "s"}]
            + ([{"type": "text", "text": text}] if text is not None else []),
            "usage": {"input_tokens": 120, "output_tokens": 40, "cache_read_input_tokens": 100,
                      "cache_creation_input_tokens": 20}}
    if iterations is not None:
        body["usage"]["iterations"] = iterations
    if details is not None:
        body["stop_details"] = details
    return body


@unittest.skipIf(anthropic is None, "the anthropic package is not installed")
class RealPackage(unittest.TestCase):
    def run_judge(self, model, reply, runs=1, status=200):
        seen = []

        def handler(request):
            seen.append((str(request.url), request.headers.get("anthropic-beta") or "", json.loads(request.content)))
            if status != 200:
                return httpx.Response(status, json={"type": "error", "error": {"type": "x", "message": "said"}})
            return httpx.Response(200, json=reply(model))

        def factory(sdk):
            return sdk.Anthropic(api_key="test-key", max_retries=0,
                                 http_client=httpx.Client(transport=httpx.MockTransport(handler)))
        return jh_judge.judge(DIFF, "", "", model=model, runs=runs, client_factory=factory), seen

    def test_the_request_the_package_sends(self):
        section, seen = self.run_judge("claude-opus-5-6", lambda m: message(m, text=json.dumps(ANSWER)), runs=3)
        self.assertEqual(len(seen), 3)
        url, beta, body = seen[-1]
        self.assertTrue(url.split("?")[0].endswith("/v1/messages"), url)
        self.assertIn(jh_judge.FALLBACK_BETA, beta)
        self.assertEqual(body["fallbacks"], "default")
        self.assertEqual(body["output_config"], {"effort": "high", "format": {"type": "json_schema",
                                                                             "schema": jh_judge.SCHEMA}})
        self.assertEqual(body["cache_control"], {"type": "ephemeral"})
        self.assertEqual((body["model"], body["max_tokens"], body["system"]),
                         ("claude-opus-5-6", jh_judge.MAX_TOKENS, jh_judge.SYSTEM))
        self.assertFalse({"temperature", "top_p", "top_k", "thinking"} & set(body))
        self.assertEqual(section["signals"]["jank"]["result"], "low")
        self.assertEqual(len(section["signals"]["jank"]["lines"]), 1)
        self.assertEqual(section["tokens"], {"input": 360, "output": 120, "cache_read": 300, "cache_write": 60})
        _, seen = self.run_judge("claude-haiku-5-5", lambda m: message(m, text=json.dumps(ANSWER)))
        self.assertEqual((seen[-1][1], "fallbacks" in seen[-1][2]), ("", False))

    def test_replies_read_through_the_packages_models(self):
        fell = [{"type": "message", "input_tokens": 1, "output_tokens": 0},
                {"type": "fallback_message", "input_tokens": 1, "output_tokens": 40, "model": "claude-opus-4-8"}]
        section, _ = self.run_judge("claude-opus-5-6", lambda m: message("claude-opus-4-8", text=json.dumps(ANSWER),
                                                                         iterations=fell))
        self.assertEqual((section["fell_back_runs"], section["served_by"]), (1, ["claude-opus-4-8"]))
        section, _ = self.run_judge("claude-opus-5-6", lambda m: message(m, stop="refusal",
                                                                         details={"type": "refusal", "category": "cyber"}))
        self.assertIn("the model declined (cyber)", section["not_run"])
        section, _ = self.run_judge("claude-opus-5-6", lambda m: message(m, stop="max_tokens", text='{"jank": '))
        self.assertIn("cut off", section["not_run"])

    def test_errors_read_through_the_packages_classes(self):
        for status, words in ((401, "authentication"), (403, "permission"), (404, "no such model"),
                              (429, "rate limited"), (400, "rejected the request"), (500, "the API answered 500")):
            section, _ = self.run_judge("claude-opus-5-6", lambda m: {}, status=status)
            self.assertIn(words, section["not_run"], status)

    def test_no_credentials_are_said_as_such(self):
        saved = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("ANTHROPIC")}
        self.addCleanup(os.environ.update, saved)
        home = os.environ.get("HOME")
        os.environ["HOME"] = "/nonexistent-home-for-this-test"         # no signed-in profile either
        self.addCleanup(lambda: os.environ.__setitem__("HOME", home) if home is not None else None)
        section = jh_judge.judge(DIFF, "", "", runs=1)
        self.assertIn(section["not_run"], ("no run gave an answer: " + jh_judge.NO_CREDENTIALS,
                                           "the anthropic client could not start: AnthropicError"))


if __name__ == "__main__":
    unittest.main()
