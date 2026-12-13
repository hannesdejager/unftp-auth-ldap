"""Exercise the validation gate without contacting GitHub or crates.io."""
import unittest
from release_notes import release_notes

MANIFEST = '[package]\nname = "unftp-auth-ldap"\nversion = "0.1.0"\n'
TAG = "v0.1.0"


class ReleaseNotesTests(unittest.TestCase):
    def test_extracts_only_the_dated_version(self):
        changes = "## [Unreleased]\nfuture work\n\n## [0.1.0] - 2026-12-13\n\n- Explain user benefit.\n\n## [0.0.1] - 2025-01-01\nold\n"
        notes = release_notes(MANIFEST, changes, TAG)
        self.assertTrue(notes.startswith("Changes in this release:\n"))
        self.assertIn("Explain user benefit", notes)
        self.assertNotIn("future work", notes)
        self.assertNotIn("2025", notes)
        self.assertIn("https://crates.io/crates/unftp-auth-ldap/0.1.0", notes)

    def test_rejects_mismatched_tags(self):
        for tag in ["0.1.0", "unftp-auth-ldap-0.1.0", "v0.1.1"]:
            with self.subTest(tag=tag), self.assertRaises(ValueError):
                release_notes(MANIFEST, "## [0.1.0] - 2026-12-13\n- change", tag)

    def test_requires_dated_nonempty_notes(self):
        for entry in ["## [Unreleased]\n- change", "## [0.1.0] - Unreleased\n- change",
                      "## [0.1.0] - 2026-02-30\n- change", "## [0.1.0] - 2026-12-13\n\n"]:
            with self.subTest(entry=entry), self.assertRaises(ValueError):
                release_notes(MANIFEST, entry, TAG)

    def test_accepts_prerelease_identity(self):
        manifest = MANIFEST.replace("0.1.0", "0.2.0-rc.1")
        notes = release_notes(manifest, "## [0.2.0-rc.1] - 2026-12-13\n- preview", "v0.2.0-rc.1")
        self.assertIn("/0.2.0-rc.1", notes)


if __name__ == "__main__":
    unittest.main()
