"""Publication invariants, without making any GitHub requests."""
import hashlib
import importlib.util
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("release.py")
SPEC = importlib.util.spec_from_file_location("fastikdrop_release", SCRIPT)
release = importlib.util.module_from_spec(SPEC) if SCRIPT.exists() else None
if release is not None:
    SPEC.loader.exec_module(release)


class FakeGitHub:
    def __init__(self, sha, fail_upload=None):
        self.sha = sha
        self.tag_sha = None
        self.release = None
        self.assets = []
        self.mutations = []
        self.fail_upload = fail_upload

    def request(self, method, path, data=None, *, binary=None, content_type=None):
        if method == "GET":
            if path == "/commits/main":
                return {"sha": self.sha}
            if path.startswith("/git/ref/tags/"):
                return {"object": {"type": "commit", "sha": self.tag_sha}} if self.tag_sha else None
            if path.startswith("/releases/tags/"):
                return self.release if self.release and not self.release.get("draft") else None
            if path.startswith("/releases?per_page=100&page="):
                return [self.release] if self.release else []
            if path == "/releases/7/assets?per_page=100":
                return self.assets
            raise AssertionError(path)
        self.mutations.append((method, path, data))
        if method == "POST" and path == "/releases":
            if self.release:
                raise ValueError("draft already exists")
            self.release = {"id": 7, "draft": True, "tag_name": data["tag_name"],
                            "target_commitish": data["target_commitish"],
                            "upload_url": "https://uploads.github.com/repos/iluvcashnhash/fastikdrop/releases/7/assets{?name,label}",
                            "html_url": "https://github.com/iluvcashnhash/fastikdrop/releases/tag/" + data["tag_name"]}
            self.tag_sha = data["target_commitish"]
            return self.release
        if method == "POST" and path.startswith("https://uploads.github.com/"):
            from urllib.parse import parse_qs, urlparse
            name = parse_qs(urlparse(path).query)["name"][0]
            if name == self.fail_upload:
                raise RuntimeError("simulated upload interruption")
            result = {"id": len(self.assets) + 100, "name": name, "size": len(binary),
                      "state": "uploaded", "digest": "sha256:" + hashlib.sha256(binary).hexdigest()}
            self.assets.append(result)
            return result
        if method == "PATCH" and path == "/releases/7":
            self.release.update(data)
            return self.release
        raise AssertionError((method, path))


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(release, "release publisher must exist")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dist = Path(self.tmp.name)
        self.sha = "a" * 40
        self.version = "0.1.0"
        for name in release.archive_names(self.version):
            (self.dist / name).write_bytes(("archive " + name).encode())

    def test_requires_all_four_archives_before_mutating_github(self):
        (self.dist / release.archive_names(self.version)[0]).unlink()
        api = FakeGitHub(self.sha)
        with self.assertRaises((ValueError, FileNotFoundError)):
            release.publish(api, self.dist, self.version, self.sha)
        self.assertEqual(api.mutations, [])

    def test_generates_checksums_and_publishes_only_verified_complete_draft(self):
        api = FakeGitHub(self.sha)
        result = release.publish(api, self.dist, self.version, self.sha)
        self.assertFalse(result["draft"])
        self.assertEqual(len(api.assets), 5)
        self.assertEqual(api.mutations[0][2]["draft"], True)
        self.assertEqual(api.mutations[-1], ("PATCH", "/releases/7", {"draft": False}))
        for line in (self.dist / "SHA256SUMS.txt").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(digest, hashlib.sha256((self.dist / name).read_bytes()).hexdigest())

    def test_interrupted_upload_stays_draft_and_retry_finishes_without_replacing_assets(self):
        api = FakeGitHub(self.sha, fail_upload=release.archive_names(self.version)[1])
        with self.assertRaisesRegex(RuntimeError, "interruption"):
            release.publish(api, self.dist, self.version, self.sha)
        self.assertTrue(api.release["draft"])
        old_asset = dict(api.assets[0])
        api.fail_upload = None
        release.publish(api, self.dist, self.version, self.sha)
        self.assertFalse(api.release["draft"])
        self.assertEqual(len(api.assets), 5)
        self.assertEqual(api.assets[0], old_asset)

    def test_existing_tag_at_different_commit_is_never_moved(self):
        api = FakeGitHub(self.sha)
        api.tag_sha = "b" * 40
        with self.assertRaisesRegex(ValueError, "tag"):
            release.publish(api, self.dist, self.version, self.sha)
        self.assertEqual(api.mutations, [])

    def test_stale_main_candidate_is_never_published(self):
        api = FakeGitHub("b" * 40)
        with self.assertRaisesRegex(ValueError, "main"):
            release.publish(api, self.dist, self.version, self.sha)
        self.assertEqual(api.mutations, [])

    def test_existing_published_release_cannot_be_overwritten(self):
        api = FakeGitHub(self.sha)
        release.publish(api, self.dist, self.version, self.sha)
        mutations_before = len(api.mutations)
        release.publish(api, self.dist, self.version, self.sha)
        self.assertEqual(len(api.mutations), mutations_before)
        (self.dist / release.archive_names(self.version)[0]).write_bytes(b"different archive")
        with self.assertRaisesRegex(ValueError, "asset"):
            release.publish(api, self.dist, self.version, self.sha)
        self.assertEqual(len(api.mutations), mutations_before)

    def test_mismatching_remote_checksum_prevents_publication(self):
        api = FakeGitHub(self.sha, fail_upload=release.archive_names(self.version)[1])
        with self.assertRaises(RuntimeError):
            release.publish(api, self.dist, self.version, self.sha)
        api.fail_upload = None
        api.assets[0]["digest"] = "sha256:" + "0" * 64
        with self.assertRaisesRegex(ValueError, "asset"):
            release.publish(api, self.dist, self.version, self.sha)
        self.assertTrue(api.release["draft"])

    def test_pull_requests_and_feature_branches_cannot_publish(self):
        env = {"GITHUB_EVENT_NAME": "push", "GITHUB_REF": "refs/heads/main",
               "GITHUB_REPOSITORY": "iluvcashnhash/fastikdrop", "GITHUB_SHA": self.sha}
        self.assertEqual(release.release_context(env), self.sha)
        for field, value in [("GITHUB_EVENT_NAME", "pull_request"),
                             ("GITHUB_REF", "refs/heads/feature"),
                             ("GITHUB_REPOSITORY", "attacker/fork")]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                release.release_context({**env, field: value})

    def test_workflow_skips_already_published_version_without_mutating_it(self):
        self.assertTrue(hasattr(release, "publication_needed"), "read-only release preflight must exist")
        api = FakeGitHub(self.sha)
        self.assertTrue(release.publication_needed(api, self.version))
        api.release = {"tag_name": "v0.1.0", "draft": True, "target_commitish": self.sha}
        self.assertTrue(release.publication_needed(api, self.version))
        api.release["draft"] = False
        self.assertFalse(release.publication_needed(api, self.version))
        self.assertEqual(api.mutations, [])


if __name__ == "__main__":
    unittest.main()
