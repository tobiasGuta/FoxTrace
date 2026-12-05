#!/usr/bin/env python3
"""FoxTrace Collector: acquisition-only research package CLI."""
import argparse
import json
import sys

import evidence_package

VERSION = "0.10.0"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version",action="version",version=VERSION)
    sub = parser.add_subparsers(dest="command",required=True)
    pack = sub.add_parser("pack",help="Package explicitly selected already acquired Places evidence")
    pack.add_argument("--profile",required=True,help="Previously acquired, quiescent profile copy")
    pack.add_argument("--output",required=True,help="New package directory on investigator storage")
    for name in ("operator","source-id","acquisition-ref"):
        pack.add_argument("--"+name,required=True)
    pack.add_argument("--authorized",action="store_true",required=True)
    check = sub.add_parser("verify",help="Check evidence package hashes")
    check.add_argument("--package",required=True)
    check.add_argument("--expected-manifest-sha256")
    check.add_argument("--authorized",action="store_true",required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "pack":
            result = evidence_package.collect(args.profile,args.output,operator=args.operator,
                     source_id=args.source_id,acquisition_ref=args.acquisition_ref,collector_version=VERSION)
        else:
            result = evidence_package.verify(args.package,args.expected_manifest_sha256)
        print(json.dumps(result,sort_keys=True))
    except (OSError,ValueError,TypeError,KeyError) as exc:
        print("FoxTrace Collector error:",str(exc),file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
