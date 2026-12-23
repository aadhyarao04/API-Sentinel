
import argparse

from .report import write_reports
from .scanner import APIScanner


def main():
    parser = argparse.ArgumentParser(
        description="API Sentinel — localhost-only API security assessment toolkit"
    )

    parser.add_argument(
        "--target",
        default="http://127.0.0.1:8000",
        help="Local practice API URL (localhost only)."
    )

    parser.add_argument(
        "--out",
        default="reports",
        help="Report output directory."
    )

    args = parser.parse_args()

    try:
        with APIScanner(args.target) as scanner:
            target = scanner.target
            findings = scanner.run()

    except ValueError as exc:
        parser.error(str(exc))

    print("\nAPI SENTINEL — SECURITY ASSESSMENT")
    print(f"Target: {target}")
    print("-" * 48)

    if not findings:
        print("No findings from configured checks.")

    for item in findings:
        print(f"[{item.severity}] {item.check_id}: {item.title}")
        print(f"  Endpoint: {item.endpoint}")
        print(f"  Evidence: {item.evidence}")

    json_path, md_path = write_reports(findings, args.out)

    print("-" * 48)
    print(f"JSON report: {json_path}")
    print(f"Markdown report: {md_path}")


if __name__ == "__main__":
    main()
