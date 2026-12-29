import unittest

from bitdi.llm import LLMClient, validate_endpoint_url


class TestLLMClient(unittest.TestCase):
    def test_blocks_metadata_and_non_http_schemes(self) -> None:
        self.assertFalse(validate_endpoint_url("file:///etc/passwd", allow_private=frozenset())[0])
        self.assertFalse(
            validate_endpoint_url("http://169.254.169.254/latest/meta-data", allow_private=frozenset())[0]
        )
        self.assertFalse(
            validate_endpoint_url("http://10.0.0.5:8080/v1/chat/completions", allow_private=frozenset())[0]
        )

    def test_allows_explicitly_allowlisted_local_ollama(self) -> None:
        ok, reason = validate_endpoint_url(
            "http://127.0.0.1:11434/v1/chat/completions",
            allow_private=frozenset({"127.0.0.1:11434"}),
        )
        self.assertTrue(ok, msg=reason)

    def test_blocks_unallowlisted_endpoint_without_crashing(self) -> None:
        client = LLMClient(
            base_url="http://169.254.169.254/v1/chat/completions",
            model="local-test",
            allow_private=frozenset(),
        )
        res = client.chat("system", "hello")
        self.assertFalse(res.ok)
        self.assertIn("blocked", res.error or "")
        self.assertEqual(len(res.prompt_sha256), 64)


if __name__ == "__main__":
    unittest.main()
