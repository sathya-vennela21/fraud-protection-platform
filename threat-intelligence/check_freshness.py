"""Read-only drift check. Never update datasets, fetch suspicious URLs, or train models."""
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from urllib.request import Request, urlopen

from validate import read

MAX_BYTES = 16 * 1024 * 1024
USER_AGENT = "FraudProtection-ReferenceFreshness/0.1"
ATTACK_REFS = "https://api.github.com/repos/mitre/cti/git/matching-refs/tags/ATT%26CK-v"
ATTACK_TAGS = "https://api.github.com/repos/mitre/cti/git/tags/"
CAPEC_XML = "https://capec.mitre.org/data/xml/capec_latest.xml"
KEV_JSON = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
CVE_ROOT = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/"

def fetch(url):
    with urlopen(Request(url, headers={"User-Agent": USER_AGENT}), timeout=25) as response:
        raw = response.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("response exceeds size limit")
    return raw

def blob_sha(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()

def catalog_versions(refs):
    versions = []
    for ref in refs:
        m = re.fullmatch(r"refs/tags/ATT&CK-v(\d+(?:\.\d+)+)", ref["ref"])
        if m:
            versions.append((tuple(map(int, m[1].split("."))), m[1], ref["object"]))
    if not versions:
        raise ValueError("no stable MITRE ATT&CK tags")
    return max(versions, key=lambda x: x[0])

def attack_check(get, expected):
    _, version, obj = catalog_versions(json.loads(get(ATTACK_REFS)))
    if obj.get("type") == "tag":
        if not re.fullmatch(r"[0-9a-f]{40}", obj["sha"]):
            raise ValueError("invalid tag hash")
        obj = json.loads(get(ATTACK_TAGS + obj["sha"]))["object"]
    if obj.get("type") != "commit":
        raise ValueError("expected released commit")
    return (version == expected["snapshot_version"] and obj["sha"] == expected["release_commit"],
            f"upstream ATT&CK {version}, pinned {expected['snapshot_version']}")

def capec_check(get, expected):
    raw = get(CAPEC_XML)
    root = ET.fromstring(raw)
    version = root.attrib["Version"]
    return (version == expected["snapshot_version"] and hashlib.sha256(raw).hexdigest() == expected["snapshot_sha256"],
            f"upstream CAPEC {version}, pinned {expected['snapshot_version']}")

def kev_check(get, expected):
    raw = get(KEV_JSON)
    data = json.loads(raw)
    ok = (blob_sha(raw) == expected["blob_sha"] and data["catalogVersion"] == expected["catalog_version"]
          and data["count"] == expected["count"] == len(data["vulnerabilities"]))
    return ok, f"upstream KEV {data['catalogVersion']} ({data['count']}), pinned {expected['catalog_version']} ({expected['count']})"

def cve_check(get, record):
    match = re.fullmatch(r"CVE-(\d{4})-(\d{4,})", record["id"])
    if not match:
        raise ValueError("invalid CVE identifier")
    year, number = match.groups()
    raw = get(f"{CVE_ROOT}{year}/{number[:-3]}xxx/{record['id']}.json")
    meta = json.loads(raw)["cveMetadata"]
    return (blob_sha(raw) == record["blob_sha"] and meta["cveId"] == record["id"] and meta["state"] == "PUBLISHED",
            f"{record['id']} upstream modified {meta['dateUpdated']}")

def checks(get=fetch):
    sources = {s["id"]:s for s in read("training_source_registry.json")["sources"]}
    tasks = [
        ("ATT&CK", lambda: attack_check(get, sources["attack_stix"])),
        ("CAPEC", lambda: capec_check(get, sources["capec"])),
        ("CISA KEV", lambda: kev_check(get, read("kev_provenance.json"))),
    ]
    tasks.extend((c["id"], lambda c=c: cve_check(get,c)) for c in read("vulnerability_examples.json"))
    def run(task):
        name, fn = task
        try:
            ok, detail = fn()
            return name, "CURRENT" if ok else "DRIFT", detail
        except Exception as exc:
            return name, "UNVERIFIED", type(exc).__name__
    with ThreadPoolExecutor(max_workers=4) as pool:
        return list(pool.map(run, tasks))

def main():
    result = checks()
    for name, status, detail in result:
        print(f"{status}: {name}: {detail}")
    print("Historical training samples and reviewed advisories are NOT checked for label currency. Review them separately.")
    if any(status != "CURRENT" for _, status, _ in result):
        print("Review and regenerate affected projections before approving updates. No files changed.")
        return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
