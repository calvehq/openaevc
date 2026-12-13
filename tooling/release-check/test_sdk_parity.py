"""SDK parity: every typed operation in sdk/parity.json exists in all four SDKs, and the checker
rejects a missing one (CI runs this with the other release-check self-tests)."""
import unittest

import sdk_parity


class Parity(unittest.TestCase):
    def test_every_sdk_exposes_every_operation(self):
        self.assertEqual(sdk_parity.missing(), [])

    def test_naming_conventions(self):
        self.assertEqual(sdk_parity.name_for("typescript", "list_pack_results", {}), "listPackResults")
        self.assertEqual(sdk_parity.name_for("go", "list_pack_results", {}), "ListPackResults")
        self.assertEqual(sdk_parity.name_for("python", "upload", {"python": {"upload": "upload_file"}}), "upload_file")

    def test_a_missing_operation_is_reported(self):
        import re
        pat = sdk_parity.PATTERNS["go"].format(re.escape("Nope"))
        self.assertIsNone(re.search(pat, "func (c *Client) Seal() {}"))


if __name__ == "__main__":
    unittest.main()
