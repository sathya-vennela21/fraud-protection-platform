import hashlib
import json
import unittest
from check_freshness import ATTACK_REFS, ATTACK_TAGS, attack_check, blob_sha, capec_check, kev_check, cve_check, checks

class FreshnessTests(unittest.TestCase):
    def test_attack_stable_numeric_version_and_pin(self):
        sha = "a" * 40
        tag = "b" * 40
        data = {ATTACK_REFS: json.dumps([
            {"ref": "refs/tags/ATT&CK-v9.9", "object": {"type":"commit", "sha":sha}},
            {"ref": "refs/tags/ATT&CK-v20.1", "object": {"type":"tag", "sha":tag}},
            {"ref": "refs/tags/ATT&CK-v99.0-beta", "object": {"type":"commit", "sha":sha}}
        ]).encode(), ATTACK_TAGS + tag: json.dumps({"object":{"type":"commit","sha":sha}}).encode()}
        self.assertTrue(attack_check(data.__getitem__, {"snapshot_version":"20.1","release_commit":sha})[0])
        self.assertFalse(attack_check(data.__getitem__, {"snapshot_version":"9.9","release_commit":sha})[0])

    def test_capec_same_version_different_bytes(self):
        raw = b'<Catalog Version="3.9"/>'
        ref = {"snapshot_version":"3.9","snapshot_sha256":hashlib.sha256(raw).hexdigest()}
        self.assertTrue(capec_check(lambda _:raw,ref)[0])
        self.assertFalse(capec_check(lambda _:raw+b" ",ref)[0])

    def test_kev_and_cve_revision(self):
        raw = b'{"catalogVersion":"x","count":1,"vulnerabilities":[{}]}'
        meta={"catalog_version":"x","count":1,"blob_sha":blob_sha(raw)}
        self.assertTrue(kev_check(lambda _:raw,meta)[0])
        self.assertFalse(kev_check(lambda _:raw+b" ",meta)[0])
        raw=b'{"cveMetadata":{"cveId":"CVE-2025-1234","state":"PUBLISHED","dateUpdated":"x"}}'
        record={"id":"CVE-2025-1234","blob_sha":blob_sha(raw)}
        self.assertTrue(cve_check(lambda _:raw,record)[0])
        self.assertFalse(cve_check(lambda _:raw+b" ",record)[0])

    def test_unavailable_is_not_current(self):
        def unavailable(_):raise TimeoutError()
        self.assertTrue(all(status=="UNVERIFIED" for _,status,_ in checks(unavailable)))

if __name__=="__main__":
    unittest.main()
