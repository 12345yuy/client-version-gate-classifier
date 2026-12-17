"""CLI wrapper: evidence in via flags, verdict out. No network calls."""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from src.core import classify_403, summarize

EXIT_CODES = {
    "version_gate": 0,
    "account_binding": 0,
    "permission_denied": 0,
    "inconclusive": 1,
    "not_403": 2,
}

_PROBE_CHOICES = ("ok", "still_403", "not_tried")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Classify why an API returned HTTP 403 from probe evidence.")
    parser.add_argument("--status", type=int, default=403)
    parser.add_argument("--message", default="")
    parser.add_argument("--client-version", default="")
    parser.add_argument("--min-version", default="")
    parser.add_argument("--retry-newer", choices=_PROBE_CHOICES,
                        default="not_tried",
                        help="result of retrying with only the client "
                             "version identifier bumped")
    parser.add_argument("--retry-other-account", choices=_PROBE_CHOICES,
                        default="not_tried",
                        help="result of retrying the same version with "
                             "another account")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    result = classify_403({
        "status_code": args.status,
        "error_message": args.message,
        "client_version": args.client_version,
        "min_version": args.min_version,
        "retry_with_newer_version": args.retry_newer,
        "retry_with_other_account": args.retry_other_account,
    })
    if args.json:
        print(json.dumps(result))
    else:
        print(summarize(result))
        for reason in result["reasons"]:
            print("- " + reason)
        for probe in result["next_probes"]:
            print("next probe: " + probe)
    return EXIT_CODES[result["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
