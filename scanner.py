import argparse
import json
from collections import Counter
from datetime import datetime, timezone


SUSPICIOUS_PATTERNS = [
    "../",
    "/admin",
    "/wp-admin",
    ".env",
    "select%20",
    "union%20",
    "cmd=",
]


def analyze_lines(lines):
    failed_logins = Counter()
    suspicious_hits = []

    for line_number, line in enumerate(lines, start=1):
        lowered = line.lower()

        if "failed" in lowered or "invalid password" in lowered:
            parts = line.split()
            if parts:
                failed_logins[parts[0]] += 1

        matched = [pattern for pattern in SUSPICIOUS_PATTERNS if pattern in lowered]
        if matched:
            suspicious_hits.append(
                {
                    "line": line_number,
                    "patterns": matched,
                    "content": line.strip(),
                }
            )

    repeated_failures = [
        {"source": source, "count": count}
        for source, count in failed_logins.items()
        if count >= 3
    ]

    return {
        "repeated_failures": repeated_failures,
        "suspicious_hits": suspicious_hits,
    }


def build_report(path):
    with open(path, "r", encoding="utf-8") as handle:
        lines = handle.readlines()

    findings = analyze_lines(lines)
    return {
        "analyzed_file": path,
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
        "total_lines": len(lines),
        "findings": findings,
    }


def main():
    parser = argparse.ArgumentParser(description="Scan log files for simple security indicators.")
    parser.add_argument("logfile", help="Path to a text log file")
    parser.add_argument("--output", help="Optional output file path")
    args = parser.parse_args()

    report = build_report(args.logfile)
    serialized = json.dumps(report, indent=2)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(serialized + "\n")
        print(f"Saved report to {args.output}")
        return

    print(serialized)


if __name__ == "__main__":
    main()
