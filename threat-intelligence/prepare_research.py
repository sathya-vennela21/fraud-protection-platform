"""Offline feature preparation from the two official UCI ZIP archives.

No networking, URL dereferencing, raw message output, or model training.
Default: 500 observations per class, selected by reproducible reservoir sampling.
Use --per-class 0 for all parseable rows in a private output directory.
Group IDs group identical normalized hostnames or message templates only;
they are not predictor features or campaign-level groups.
"""
import argparse
import csv
import hashlib
import io
import ipaddress
import json
import random
import re
import zipfile
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

URL = re.compile(r"(?i)\b(?:https?://|www\.)\S+")
DIGITS = re.compile(r"\d+")
SPACE = re.compile(r"\s+")

def zip_text(path, member, limit):
    zf = zipfile.ZipFile(path)
    info = zf.getinfo(member)
    if info.file_size > limit:
        zf.close()
        raise ValueError("Unexpected source size")
    # Open only the exact member as text; nothing is extracted or executed.
    return zf, io.TextIOWrapper(zf.open(info), encoding="utf-8-sig", errors="strict", newline="")

def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def origin_features(raw):
    try:
        parsed = urlsplit(raw.strip())
        if parsed.scheme.lower() not in {"http", "https"} or parsed.username is not None or parsed.password is not None:
            return None
        host = parsed.hostname
        if not host:
            return None
        host = host.lower().rstrip(".").encode("idna").decode("ascii")
        if not host or len(host) > 253 or "%" in host or any(ch.isspace() for ch in host):
            return None
        port = parsed.port
        if port is not None and port < 1:
            return None
        try:
            ipaddress.ip_address(host)
            literal = 1
        except ValueError:
            literal = 0
            if not re.fullmatch(r"[a-z0-9.-]+", host) or any(not part for part in host.split(".")):
                return None
        scheme = parsed.scheme.lower()
        return host, [len(host), 1 if literal else len(host.split(".")), host.count("-"),
                      sum(ch.isdigit() for ch in host), literal, int(scheme == "https"),
                      int(port is not None and port != (443 if scheme=="https" else 80))]
    except (ValueError, UnicodeError):
        return None

def sms_features(message):
    template = SPACE.sub(" ", DIGITS.sub("<number>", URL.sub("<url>", message.lower()))).strip()
    return template, [len(message), len(message.split()), sum(c.isdigit() for c in message),
                      sum(c in "!?" for c in message), int(bool(URL.search(message))),
                      int(bool(re.search(r"\b(?:otp|passcode|verification code)\b", message, re.I))),
                      int(bool(re.search(r"\b(?:urgent|immediately|now)\b", message, re.I)))]

class Sampler:
    def __init__(self, per_class):
        self.per_class = per_class
        self.random = random.Random(42)
        self.groups = {}
        self.counts = Counter()
        self.rows = {0: [], 1: []}
    def add(self, group_key, values, label):
        # Opaque grouping key only. Exact-host/template grouping is not enough
        # for campaign-level evaluation; exclude this ID from model features.
        group = self.groups.setdefault(group_key, len(self.groups) + 1)
        self.counts[label] += 1
        bucket = self.rows[label]
        row = [f"g{group:06d}", *values, label]
        if self.per_class == 0 or len(bucket) < self.per_class:
            bucket.append(row)
        else:
            i = self.random.randrange(self.counts[label])
            if i < self.per_class:
                bucket[i] = row
    def write(self, filename, headers):
        rows = self.rows[0] + self.rows[1]
        self.random.shuffle(rows)
        with filename.open("w", encoding="utf-8", newline="") as f:
            w = csv.writer(f, lineterminator="\n")
            w.writerow(headers)
            w.writerows(rows)
        return {"accepted_label_counts":dict(self.counts),
                "output_label_counts":{k:len(v) for k,v in self.rows.items()},
                "output_rows":len(rows),"output_sha256":digest(filename)}

def prepare_urls(path, out, per_class):
    zf, stream = zip_text(path, "PhiUSIIL_Phishing_URL_Dataset.csv", 100_000_000)
    sampler = Sampler(per_class)
    rejected = Counter(); original = Counter()
    with zf, stream:
        reader = csv.DictReader(stream)
        assert {"URL","label"} <= set(reader.fieldnames or []), "Unexpected URL CSV schema"
        for row in reader:
            src_label = row.get("label")
            if src_label not in {"0","1"}:
                rejected["invalid_label"] += 1
                continue
            original[src_label] += 1
            # UCI label 1=legitimate, 0=phishing; our binary phishing label reverses it.
            result = origin_features(row["URL"])
            if result is None:
                rejected["invalid_origin"] += 1
                continue
            host, features = result
            sampler.add(host, features, int(src_label=="0"))
    meta = sampler.write(out, ["group_id","host_length","host_label_count","host_hyphens","host_digits","host_is_ip","uses_https","nondefault_port","label_phishing"])
    return {**meta, "source_label_counts":dict(original), "excluded":dict(rejected), "archive_sha256":digest(path),
            "label_mapping":"0=legitimate, 1=phishing; source UCI mapping reversed",
            "grouping":"Exact hostname only; not a feature; registrable-domain/campaign grouping needed before evaluation"}

def prepare_sms(path, out, per_class):
    zf, stream = zip_text(path, "SMSSpamCollection", 2_000_000)
    sampler = Sampler(per_class)
    original = Counter(); rejected = Counter()
    with zf, stream:
        for line in stream:
            label, sep, msg = line.rstrip("\r\n").partition("\t")
            if not sep or label not in {"ham","spam"}:
                rejected["invalid_row"] += 1
                continue
            original[label] += 1
            template, features = sms_features(msg)
            sampler.add(template, features, int(label=="spam"))
    meta = sampler.write(out, ["group_id","character_count","word_count","digit_count","emphasis_punctuation_count","has_url_token","authentication_word_flag","urgency_word_flag","label_spam"])
    return {**meta, "source_label_counts":dict(original), "excluded":dict(rejected), "archive_sha256":digest(path),
            "label_mapping":"0=ham, 1=spam (NOT verified fraud)",
            "grouping":"Exact normalized message template only; not a feature; near-duplicate/campaign grouping needed before evaluation"}

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--url-zip", type=Path, required=True)
    p.add_argument("--sms-zip", type=Path, required=True)
    p.add_argument("--output-dir", type=Path, required=True)
    p.add_argument("--per-class", type=int, default=500)
    args = p.parse_args()
    if args.per_class < 0:
        p.error("--per-class must be nonnegative")
    args.output_dir.mkdir(parents=True, exist_ok=True)
    paths = [args.output_dir / name for name in ["url_features.csv","sms_features.csv","research_provenance.json"]]
    if any(path.exists() for path in paths):
        p.error("Use an empty output directory to avoid overwriting existing data")
    url_meta = prepare_urls(args.url_zip, paths[0], args.per_class)
    sms_meta = prepare_sms(args.sms_zip, paths[1], args.per_class)
    meta = {"version":"0.1","source_urls":[
        "https://archive.ics.uci.edu/dataset/967/phiusil-phishing-url-dataset",
        "https://archive.ics.uci.edu/dataset/228/sms%2Bspam%2Bcollection"],
        "license":"CC BY 4.0; see source registry for attribution",
        "per_class_limit":args.per_class,"url":url_meta,"sms":sms_meta,
        "note":"Prepared from actual historical research records, not current IOC or verified multichannel fraud labels. No raw URL or message text in output. Balanced sample is not representative prevalence."}
    paths[2].write_text(json.dumps(meta,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(meta,indent=2))

if __name__ == "__main__":
    main()
