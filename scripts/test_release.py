from datetime import datetime, timezone
import io
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

import release


class ReleaseTests(unittest.TestCase):
    def test_release_notes_skip_unreleased_and_reference_links(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(release, "ROOT", Path(tmp)):
            changelog = Path(tmp) / "CHANGELOG.md"
            changelog.write_text("## [Unreleased]\n\n- Draft\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "finalize"):
                release.release_notes("0.1.0")
            changelog.write_text(
                "## [Unreleased]\n\n- Draft\n\n## [0.1.0] - 2026-12-18\n\n"
                "### Added\n\n- Initial release\n\n[0.1.0]: https://example.com/v.0.1.0\n",
                encoding="utf-8",
            )
            self.assertEqual(release.release_notes("0.1.0"), "### Added\n\n- Initial release")

    def test_checkout_rejects_nonmatching_remote_commit(self):
        sha = "a" * 40
        with patch.object(release, "output", side_effect=[sha, "", f"https://github.com/{release.REPO}.git", "b" * 40]):
            with self.assertRaisesRegex(ValueError, "origin/main"):
                release.check_checkout(sha)

    def test_only_rate_limit_retried_and_respects_registrys_time(self):
        now = datetime(2026, 12, 18, 12, 55, 35, tzinfo=timezone.utc)
        self.assertEqual(release.retry_delay(
            "(status 429 Too Many Requests) Please try again after Fri, 18 Dec 2026 12:56:35 GMT", 1, now
        ), 62)
        self.assertEqual(release.retry_delay("429 Too Many Requests", 2, now), 120)
        self.assertIsNone(release.retry_delay("status 403", 1, now))

    def test_partial_publish_skips_only_exact_revision(self):
        sha = "a" * 40
        with patch.object(release, "published_from", return_value=sha), patch.object(release, "run") as run:
            release.publish_package("transport-lattice-model", "0.1.0", sha)
            run.assert_not_called()
        with patch.object(release, "published_from", return_value="b" * 40), patch.object(release, "run") as run:
            with self.assertRaisesRegex(ValueError, "do not mix revisions"):
                release.publish_package("transport-lattice-model", "0.1.0", sha)
            run.assert_not_called()

    def test_retry_can_observe_registry_publication_after_failed_command(self):
        sha = "a" * 40
        result = subprocess.CompletedProcess([], 101, "", "error: status 429 Too Many Requests\n")
        with (
            patch.object(release, "published_from", side_effect=[None, sha]),
            patch.object(release, "run", return_value=result) as run,
            patch.object(release.time, "sleep") as sleep,
        ):
            release.publish_package("transport-lattice-model", "0.1.0", sha)
            run.assert_called_once()
            sleep.assert_called_once_with(60)

    def test_indexed_archive_retries_transient_missing_object(self):
        missing = HTTPError("https://example.invalid", 404, "missing", None, None)
        with (
            patch.object(release, "urlopen", side_effect=[missing, io.BytesIO(b"archive")]),
            patch.object(release.time, "sleep") as sleep,
        ):
            self.assertEqual(release.wait_for_archive(None, "transport-lattice", "0.1.0"), b"archive")
            self.assertEqual(sleep.call_count, 2)

    def test_retry_after_header_formats(self):
        now = datetime(2026, 12, 18, 12, 55, 35, tzinfo=timezone.utc)
        self.assertEqual(release.retry_after_delay("120", now), 120)
        self.assertEqual(release.retry_after_delay("Fri, 18 Dec 2026 12:56:35 GMT", now), 61)
        self.assertIsNone(release.retry_after_delay("invalid", now))
        self.assertIsNone(release.retry_after_delay(None, now))

    def test_initial_archive_response_respects_retry_after(self):
        with (
            patch.object(release, "urlopen", return_value=io.BytesIO(b"archive")),
            patch.object(release.time, "sleep") as sleep,
        ):
            self.assertEqual(
                release.wait_for_archive(None, "transport-lattice", "0.1.0", {"Retry-After": "75"}),
                b"archive",
            )
            sleep.assert_called_once_with(75)

    def test_archive_respects_retry_after(self):
        error = HTTPError("https://example.invalid", 429, "limited", {"Retry-After": "42"}, None)
        with (
            patch.object(release, "urlopen", side_effect=[error, io.BytesIO(b"archive")]),
            patch.object(release.time, "sleep") as sleep,
        ):
            self.assertEqual(release.wait_for_archive(None, "transport-lattice", "0.1.0"), b"archive")
            self.assertEqual([call.args[0] for call in sleep.call_args_list], [5, 42])

    def test_indexed_archive_does_not_retry_other_http_errors(self):
        error = HTTPError("https://example.invalid", 500, "error", None, None)
        with (
            patch.object(release, "urlopen", side_effect=error) as fetch,
            patch.object(release.time, "sleep"),
        ):
            with self.assertRaises(RuntimeError):
                release.wait_for_archive(None, "transport-lattice", "0.1.0")
            fetch.assert_called_once()

    def test_successful_publish_waits_for_exact_revision(self):
        sha = "a" * 40
        result = subprocess.CompletedProcess([], 0, "", "")
        with (
            patch.object(release, "published_from", side_effect=[None, None, sha]),
            patch.object(release, "run", return_value=result) as run,
            patch.object(release.time, "sleep") as sleep,
        ):
            release.publish_package("transport-lattice-model", "0.1.0", sha)
            run.assert_called_once()
            sleep.assert_called_once_with(5)

    def test_archive_rejects_path_escape(self):
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w") as archive:
            archive.addfile(tarfile.TarInfo("../outside"), io.BytesIO())
        data.seek(0)
        with tempfile.TemporaryDirectory() as tmp, tarfile.open(fileobj=data) as archive:
            with self.assertRaisesRegex(ValueError, "invalid package path"):
                release.unpack(archive, Path(tmp))


if __name__ == "__main__":
    unittest.main()
