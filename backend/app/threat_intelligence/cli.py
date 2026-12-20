"""Command-line entry points for the offline threat-intelligence package."""
import argparse
import sys
from datetime import datetime
from pathlib import Path

from app.threat_intelligence.freshness import stale_sources
from app.threat_intelligence.ingest import ingest_jsonl, write_jsonl
from app.threat_intelligence.registry import DEFAULT_INVENTORY, load_sources


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    ingest = commands.add_parser("ingest", help="Normalize approved JSONL records offline")
    ingest.add_argument("--input", type=Path, required=True)
    ingest.add_argument("--output", type=Path, required=True)
    ingest.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY)
    ingest.add_argument("--collected-at", type=datetime.fromisoformat)
    freshness = commands.add_parser("check-freshness", help="Check source-review dates; no network requests")
    freshness.add_argument("--inventory", type=Path, default=DEFAULT_INVENTORY)
    args = parser.parse_args(argv)
    try:
        if args.command == "ingest":
            records = ingest_jsonl(args.input, args.collected_at, args.inventory)
            write_jsonl(records, args.output)
            print(f"Normalized {len(records)} unique records")
            return 0
        stale = stale_sources(load_sources(args.inventory))
        if stale:
            print("Source reviews are stale: " + ", ".join(stale), file=sys.stderr)
            return 1
        print("Source reviews are within their documented review intervals")
        return 0
    except (OSError, ValueError) as exc:
        print(f"Threat-intelligence operation failed: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
