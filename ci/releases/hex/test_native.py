import unittest
from unittest.mock import patch

import native


class NativeRelease(unittest.TestCase):
    def setUp(self):
        self.sha = "a" * 40
        self.run = {"head_branch": "v1.2.3", "head_sha": self.sha,
                    "status": "completed", "conclusion": "success"}
        self.ref = {"type": "commit", "sha": self.sha}
        names = [f"libashvault_nif-v1.2.3-nif-2.16-{arch}-{target}.so.tar.gz"
                 for arch in ("aarch64", "x86_64")
                 for target in ("apple-darwin", "unknown-linux-gnu", "unknown-linux-musl")]
        self.receipt = "\n".join("b" * 64 + "  " + name for name in names)
        self.release = {"draft": False, "body": self.receipt, "assets": [
            {"name": name, "digest": "sha256:" + "b" * 64} for name in reversed(names)]}

    def check(self):
        responses = [{"workflow_runs": [self.run]}, {"object": self.ref}, self.release]
        with patch.object(native, "github", side_effect=responses):
            return native.manifest("1.2.3", self.sha)

    def test_matching_archives(self):
        self.assertEqual(self.check(), self.receipt)

    def test_rejects_unverified_archives(self):
        for target, change in [(self.run, {"conclusion": "failure"}),
                               (self.ref, {"sha": "c" * 40}),
                               (self.release, {"assets": self.release["assets"][:-1]}),
                               (self.release, {"body": ""})]:
            with self.subTest(change=change), patch.dict(target, change), self.assertRaises(SystemExit):
                self.check()


if __name__ == "__main__":
    unittest.main()
