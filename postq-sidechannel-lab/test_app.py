"""Regression tests for the deliberately vulnerable and hardened twins."""

import base64
import unittest

import app as lab


class SideChannelLabTests(unittest.TestCase):
    def setUp(self):
        self.client = lab.app.test_client()

    def test_index_keeps_safety_disclaimer(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertIn("does not break ML-KEM", body["disclaimer"])
        self.assertIn("Self-contained", body["safety"])

    def test_demo_public_key_has_ml_kem_768_shape(self):
        body = self.client.get("/public-key").get_json()
        self.assertEqual(len(base64.b64decode(body["public_key_b64"])), 1184)

    def test_error_oracle_is_removed_by_hardened_endpoint(self):
        correct_prefix = {"ciphertext_b64": "", "key_guess": "p"}
        wrong_prefix = {"ciphertext_b64": "", "key_guess": "x"}
        self.assertEqual(
            self.client.post("/vulnerable/decaps-error", json=correct_prefix).status_code,
            422,
        )
        self.assertEqual(
            self.client.post("/vulnerable/decaps-error", json=wrong_prefix).status_code,
            400,
        )
        hardened_correct = self.client.post("/hardened/decaps-error", json=correct_prefix)
        hardened_wrong = self.client.post("/hardened/decaps-error", json=wrong_prefix)
        self.assertEqual(hardened_correct.status_code, hardened_wrong.status_code)
        self.assertEqual(hardened_correct.data, hardened_wrong.data)

    def test_hardened_size_channel_is_fixed_length(self):
        sizes = {
            len(
                self.client.post(
                    "/hardened/decaps-size",
                    json={"ciphertext_b64": "", "key_guess": guess},
                ).data
            )
            for guess in ("", "p", "pq-key", "totally-wrong")
        }
        self.assertEqual(sizes, {lab.HARDENED_SIZE_BYTES})


if __name__ == "__main__":
    unittest.main()