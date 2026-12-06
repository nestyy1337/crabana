import hashlib
import unittest

from run import validate_profile
from snapshot_profile import bundled_packages, newest_profile, newest_snapshot, snapshot_profile


class SnapshotProfileTests(unittest.TestCase):
    def test_newest_snapshot_compares_numerically(self):
        versions = ["9.5.5", "9.4.9-SNAPSHOT", "9.10.0-SNAPSHOT", "9.9.0-SNAPSHOT", "10.0.0"]
        self.assertEqual(newest_snapshot(versions), "9.10.0-SNAPSHOT")
        with self.assertRaises(RuntimeError):
            newest_snapshot(["9.5.5"])

    def test_snapshot_profile_pins_stack_images_and_keeps_base_locks(self):
        base = newest_profile()
        profile = snapshot_profile("9.6.0-SNAPSHOT", base, resolve=lambda image, tag: "sha256:" + "a" * 64)
        validate_profile(profile)
        self.assertEqual(profile["version"], "9.6.0-SNAPSHOT")
        self.assertEqual(profile["images"]["KIBANA_IMAGE"], "docker.elastic.co/kibana/kibana@sha256:" + "a" * 64)
        self.assertEqual(profile["images"]["EPR_IMAGE"], base["images"]["EPR_IMAGE"])
        self.assertEqual(profile["package_sha256"], base["package_sha256"])
        self.assertNotEqual(base["version"], profile["version"])

    def test_snapshot_profile_locks_packages_to_the_bundled_versions(self):
        base = newest_profile()
        bundled = {"elastic_agent": "99.0.0", "fleet_server": base["packages"]["fleet_server"], "endpoint": "1.0.0"}
        fetched = []
        def download(url):
            fetched.append(url)
            return url.encode()
        profile = snapshot_profile("9.6.0-SNAPSHOT", base, resolve=lambda image, tag: "sha256:" + "a" * 64,
                                   bundled=bundled, download=download)
        validate_profile(profile)
        self.assertEqual(profile["packages"], {**base["packages"], "elastic_agent": "99.0.0"})
        self.assertEqual(fetched, ["https://epr.elastic.co/epr/elastic_agent/elastic_agent-99.0.0.zip",
                                   "https://epr.elastic.co/epr/elastic_agent/elastic_agent-99.0.0.zip.sig"])
        self.assertEqual(profile["package_sha256"]["elastic_agent-99.0.0.zip"], hashlib.sha256(fetched[0].encode()).hexdigest())
        self.assertFalse(any(key.startswith("elastic_agent-" + base["packages"]["elastic_agent"]) for key in profile["package_sha256"]))
        self.assertEqual(base["packages"]["elastic_agent"], newest_profile()["packages"]["elastic_agent"])

    def test_bundled_packages_skips_comments(self):
        text = '/*\n  Bundled with Kibana [see below]\n*/\n\n[\n  // Stack-aligned\n  {"name": "elastic_agent", "version": "2.9.7"},\n  {"name": "fleet_server", "version": "1.6.1"}\n]\n'
        self.assertEqual(bundled_packages(text), {"elastic_agent": "2.9.7", "fleet_server": "1.6.1"})


if __name__ == "__main__":
    unittest.main()
