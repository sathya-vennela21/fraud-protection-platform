"""Operator CLI: intentionally not a request-time backend endpoint."""
import argparse
import json
from .catalog import Catalog, DEFAULT_DB
from .sources import BY_ID, SOURCES


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default=str(DEFAULT_DB))
    commands = parser.add_subparsers(dest="command", required=True)
    refresh = commands.add_parser("refresh")
    refresh.add_argument("--live", action="store_true", help="Allow only the four reviewed publisher endpoints")
    commands.add_parser("status")
    lookup = commands.add_parser("lookup")
    lookup.add_argument("source", choices=BY_ID)
    lookup.add_argument("reference")
    lookup.add_argument("--allow-synthetic", action="store_true")
    args = parser.parse_args(argv)
    with Catalog(args.db) as catalog:
        if args.command == "refresh":
            selected = [s for s in SOURCES if args.live or s.url is None]
            outcomes = [catalog.refresh(s.id, live=args.live) for s in selected]
            output = catalog.inventory()
            success = all(outcomes) and all(catalog.status(s.id)["status"] in {"current", "reviewed_local"} for s in selected)
        elif args.command == "status":
            output, success = catalog.inventory(), True
        else:
            output = catalog.lookup(args.source, args.reference, allow_synthetic=args.allow_synthetic)
            success = output["status"] == "reference_found"
        print(json.dumps(output, indent=2, ensure_ascii=False))
        return 0 if success else 1


if __name__ == "__main__":
    raise SystemExit(main())
