"""Bounded ingestion and minimized projections; no indicator or event URL is visited."""
import json
import re
import time
import xml.etree.ElementTree as ET
from datetime import date, datetime
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .sources import BY_ID, ROOT, Source

SCHEMA_VERSION = 1
CVE = re.compile(r"CVE-\d{4}-\d{4,19}")
TECHNIQUE = re.compile(r"T\d{4}(?:\.\d{3})?")
CAPEC = re.compile(r"[1-9]\d{0,6}")
VERSION = re.compile(r"[0-9]+(?:\.[0-9]+){1,3}")
DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


class RejectedFeed(ValueError):
    """A publisher payload cannot safely become a catalog snapshot."""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch(source: Source) -> bytes:
    # No web API/user input can supply a URL, endpoint, credentials or headers.
    if BY_ID.get(source.id) != source or source.url is None:
        raise RejectedFeed("source is not approved for network intake")
    request = Request(source.url, headers={"User-Agent": "FraudProtection-CE11/1.0",
                                          "Accept-Encoding": "identity"})
    deadline = time.monotonic() + 120
    with build_opener(NoRedirect()).open(request, timeout=20) as response:
        if response.geturl() != source.url or response.status != 200:
            raise RejectedFeed("unexpected endpoint or status")
        chunks = []
        count = 0
        while True:
            if time.monotonic() > deadline:
                raise RejectedFeed("download time limit")
            chunk = response.read(min(256 * 1024, source.max_bytes + 1 - count))
            if not chunk:
                break
            count += len(chunk)
            if count > source.max_bytes:
                raise RejectedFeed("payload too large")
            chunks.append(chunk)
    return b"".join(chunks)


def bounded(value, limit=256):
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise RejectedFeed("missing or oversized text")
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise RejectedFeed("control characters in text")
    return value.strip()


def checked(pattern, value):
    value = bounded(value, 64)
    if not pattern.fullmatch(value):
        raise RejectedFeed("invalid reference format")
    return value


def day(value):
    return date.fromisoformat(checked(DATE, value)).isoformat()


def timestamp(value):
    value = bounded(value, 64)
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.utcoffset() is None:
        raise RejectedFeed("upstream timestamp has no timezone")
    return parsed.isoformat()


def record(identifier, name, attributes):
    return {"id": identifier, "name": bounded(name), "attributes": attributes}


def kev(raw):
    data = json.loads(raw)
    rows = data["vulnerabilities"]
    if type(data["count"]) is not int or not isinstance(rows, list) or data["count"] != len(rows):
        raise RejectedFeed("KEV count mismatch")
    result = []
    for item in rows:
        identifier = checked(CVE, item["cveID"])
        result.append(record(identifier, item["vulnerabilityName"], {
            "vendor": bounded(item["vendorProject"]),
            "product": bounded(item["product"]),
            "date_added": day(item["dateAdded"]),
            "known_exploited": True,
        }))
    return checked(VERSION, data["catalogVersion"]), timestamp(data["dateReleased"]), result


def attack(raw, source):
    data = json.loads(raw)
    if data.get("type") != "bundle" or not isinstance(data.get("objects"), list):
        raise RejectedFeed("not an ATT&CK STIX bundle")
    objects = data["objects"]
    collections = [x for x in objects if x.get("type") == "x-mitre-collection"]
    if len(collections) != 1:
        raise RejectedFeed("expected a single ATT&CK collection")
    collection = collections[0]
    domain = {"attack_enterprise": "enterprise-attack", "attack_mobile": "mobile-attack"}[source.id]
    result = []
    for item in objects:
        if item.get("type") != "attack-pattern" or item.get("revoked") or item.get("x_mitre_deprecated"):
            continue
        domains = item.get("x_mitre_domains", [])
        if domain not in domains:
            raise RejectedFeed("technique outside requested domain")
        references = [x["external_id"] for x in item["external_references"]
                      if x.get("source_name") == "mitre-attack" and "external_id" in x]
        # Mobile releases may use mitre-mobile-attack as the source name.
        if not references and domain == "mobile-attack":
            references = [x["external_id"] for x in item["external_references"]
                          if x.get("source_name") == "mitre-mobile-attack" and "external_id" in x]
        if len(references) != 1:
            raise RejectedFeed("missing or ambiguous technique ID")
        phases = sorted({bounded(x["phase_name"], 80) for x in item.get("kill_chain_phases", [])
                         if x.get("kill_chain_name") in ("mitre-attack", "mitre-mobile-attack")})
        result.append(record(checked(TECHNIQUE, references[0]), item["name"], {
            "domain": domain,
            "tactics": phases,
            "modified_at": timestamp(item["modified"]),
        }))
    return checked(VERSION, collection["x_mitre_version"]), timestamp(collection["modified"]), result


def capec(raw):
    xml = raw.decode("utf-8-sig")
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)", xml, re.I):
        raise RejectedFeed("DTD/entity declaration is forbidden")
    root = ET.fromstring(xml)
    ns = "{http://capec.mitre.org/capec-3}"
    if root.tag != ns + "Attack_Pattern_Catalog":
        raise RejectedFeed("unexpected CAPEC root")
    patterns = root.find(ns + "Attack_Patterns")
    if patterns is None:
        raise RejectedFeed("CAPEC patterns absent")
    result = []
    for item in patterns.findall(ns + "Attack_Pattern"):
        status = bounded(item.attrib["Status"], 64)
        if status.lower() in ("deprecated", "obsolete"):
            continue
        identifier = "CAPEC-" + checked(CAPEC, item.attrib["ID"])
        result.append(record(identifier, item.attrib["Name"], {
            "status": status,
            "abstraction": bounded(item.attrib["Abstraction"], 64),
        }))
    return checked(VERSION, root.attrib["Version"]), day(root.attrib["Date"]), result


def curated(raw, source):
    data = json.loads(raw)
    rows = data[source.id]
    result = []
    for item in rows:
        attrs = item["attributes"]
        if source.id == "social_engineering":
            identifier = checked(re.compile(r"SE-\d{2}"), item["id"])
            attrs = {"observation": bounded(attrs["observation"], 500)}
        elif source.id == "demo_indicators":
            identifier = checked(re.compile(r"DEMO-IOC-\d{2}"), item["id"])
            value = checked(re.compile(r"[a-z0-9-]+\.invalid"), attrs["value"])
            if attrs["type"] != "domain":
                raise RejectedFeed("synthetic domain only")
            attrs = {"type": "domain", "value": value}
        else:
            identifier = checked(re.compile(r"DEMO-SC-\d{2}"), item["id"])
            channels = attrs["channels"]
            if not channels or any(c not in {"web", "email", "sms", "call", "notification", "transaction"} for c in channels):
                raise RejectedFeed("unexpected synthetic channel")
            if attrs["outcome"] not in {"synthetic_suspected_fraud", "synthetic_benign", "synthetic_unknown"}:
                raise RejectedFeed("not a synthetic outcome")
            attrs = {"channels": channels, "outcome": attrs["outcome"]}
        result.append(record(identifier, item["name"], attrs))
    return checked(VERSION, data["version"]), day(data["reviewed_on"]), result


def read_local(source):
    if source.url is not None or source.mode not in {"curated_reference", "synthetic"}:
        raise RejectedFeed("not a local curated source")
    return (ROOT / "curated.json").read_bytes()


def project(source, raw):
    if not isinstance(raw, bytes) or not raw or len(raw) > source.max_bytes:
        raise RejectedFeed("payload outside approved size")
    if source.id == "cisa_kev":
        version, released, records = kev(raw)
    elif source.id in {"attack_enterprise", "attack_mobile"}:
        version, released, records = attack(raw, source)
    elif source.id == "capec":
        version, released, records = capec(raw)
    else:
        version, released, records = curated(raw, source)
    ids = {r["id"] for r in records}
    if len(records) < source.min_records or len(ids) != len(records):
        raise RejectedFeed("incomplete or duplicate projection")
    return version, released, sorted(records, key=lambda r: r["id"])
