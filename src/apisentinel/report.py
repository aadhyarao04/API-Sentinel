
import json
from datetime import datetime, timezone
from pathlib import Path

from .models import Finding


TOOL_NAME = "API Sentinel"
TOOL_VERSION = "1.0.0"
ASSESSMENT_SCOPE = "Localhost practice API only"


def calculate_summary(findings: list[Finding]) -> dict:
    """Calculate the number of findings in each severity category."""

    return {
        "total_findings": len(findings),
        "high": sum(f.severity.upper() == "HIGH" for f in findings),
        "medium": sum(f.severity.upper() == "MEDIUM" for f in findings),
        "low": sum(f.severity.upper() == "LOW" for f in findings),
        "info": sum(f.severity.upper() == "INFO" for f in findings),
    }


def generate_reproduction_steps(finding: Finding) -> list[str]:
    """Generate finding-specific reproduction guidance."""

    if finding.check_id == "AUTHZ-001":
        return [
            "Start the API Sentinel localhost practice API.",
            "Authenticate using the Alice test account.",
            "Obtain the authentication token from the login response.",
            f"Send an authenticated GET request to {finding.endpoint}.",
            "Inspect the HTTP response status and returned resource identity.",
            "Verify whether the returned resource belongs to the authenticated user.",
            "Compare the result with the corresponding secure endpoint."
        ]

    return [
        "Start the localhost practice API.",
        "Run API Sentinel against the configured local target.",
        f"Review the evidence recorded for {finding.check_id}.",
        "Repeat the relevant check and verify the result manually."
    ]


def build_json_report(
    findings: list[Finding],
    generated_at: datetime,
    report_id: str
) -> dict:
    """Build the structured JSON assessment report."""

    return {
        "tool": TOOL_NAME,
        "version": TOOL_VERSION,
        "report_id": report_id,
        "generated_at_utc": generated_at.isoformat(),
        "scope": ASSESSMENT_SCOPE,
        "summary": calculate_summary(findings),
        "findings": [
            {
                **finding.to_dict(),
                "finding_id": f"AS-{index:03d}",
                "reproduction_steps": generate_reproduction_steps(finding),
            }
            for index, finding in enumerate(findings, start=1)
        ],
        "assessment_notes": [
            "Assessment performed against a localhost practice API.",
            "Findings are based on configured automated checks.",
            "Results require manual review before being treated as confirmed vulnerabilities.",
            "This tool does not replace a comprehensive penetration test."
        ]
    }


def build_markdown_report(
    findings: list[Finding],
    generated_at: datetime,
    report_id: str,
    json_path: Path,
    md_path: Path
) -> str:
    """Build the human-readable Markdown assessment report."""

    summary = calculate_summary(findings)

    lines = [
        "# API Sentinel Security Assessment",
        "",
        f"**Report ID:** `{report_id}`",
        "",
        f"**Tool:** {TOOL_NAME} v{TOOL_VERSION}",
        "",
        f"**Generated (UTC):** {generated_at.isoformat()}",
        "",
        f"**Assessment scope:** {ASSESSMENT_SCOPE}",
        "",
        "---",
        "",
        "## 1. Executive Summary",
        "",
        f"API Sentinel identified **{summary['total_findings']} finding(s)**.",
        "",
        "| Severity | Count |",
        "|---|---:|",
        f"| High | {summary['high']} |",
        f"| Medium | {summary['medium']} |",
        f"| Low | {summary['low']} |",
        f"| Informational | {summary['info']} |",
        "",
        "## 2. Findings Overview",
        "",
        "| ID | Check | Severity | Title |",
        "|---|---|---|---|",
    ]

    if findings:
        for index, item in enumerate(findings, start=1):
            lines.append(
                f"| AS-{index:03d} | {item.check_id} | "
                f"{item.severity} | {item.title} |"
            )
    else:
        lines.append("| — | — | — | No findings reported |")

    lines.extend([
        "",
        "## 3. Detailed Findings",
        "",
    ])

    if not findings:
        lines.append(
            "No findings were reported by the configured security checks."
        )

    for index, item in enumerate(findings, start=1):
        finding_id = f"AS-{index:03d}"

        lines.extend([
            f"### 3.{index} [{item.severity}] {item.title}",
            "",
            f"**Finding ID:** `{finding_id}`",
            "",
            f"**Check ID:** `{item.check_id}`",
            "",
            f"**Affected endpoint:** `{item.endpoint}`",
            "",
            f"**Confidence:** {item.confidence}",
            "",
            f"**Impact:** {item.impact}",
            "",
            "#### 3." + str(index) + ".1 Technical Evidence",
            "",
            "```text",
            item.evidence,
            "```",
            "",
            "#### 3." + str(index) + ".2 Reproduction Steps",
            "",
        ])

        for step_number, step in enumerate(
            generate_reproduction_steps(item),
            start=1
        ):
            lines.append(f"{step_number}. {step}")

        lines.extend([
            "",
            "#### 3." + str(index) + ".3 Remediation",
            "",
            item.recommendation,
            "",
            "#### 3." + str(index) + ".4 Classification",
            "",
            f"- **CWE:** {item.cwe or 'Not assigned'}",
            f"- **Severity:** {item.severity}",
            f"- **Confidence:** {item.confidence}",
            "",
            "#### References",
            "",
        ])

        if item.references:
            for reference in item.references:
                lines.append(f"- {reference}")
        else:
            lines.append("- No references provided.")

        lines.append("")

    lines.extend([
        "---",
        "",
        "## 4. Assessment Methodology",
        "",
        "- Automated checks were executed against the configured localhost API.",
        "- Findings were generated from observed HTTP responses and configured security checks.",
        "- The scanner is restricted to loopback targets.",
        "- Reproduction guidance is provided for further manual verification.",
        "",
        "## 5. Assessment Limitations",
        "",
        "- Automated checks cannot identify every possible API vulnerability.",
        "- A reported finding should be manually validated.",
        "- No claim is made that untested endpoints are secure.",
        "- This tool does not replace a comprehensive penetration test.",
        "",
        "## 6. Output Files",
        "",
        f"- JSON report: `{json_path.name}`",
        f"- Markdown report: `{md_path.name}`",
        "",
    ])

    return "\n".join(lines)


def write_reports(
    findings: list[Finding],
    output_dir: str = "reports"
) -> tuple[Path, Path]:
    """Generate JSON and Markdown security assessment reports."""

    folder = Path(output_dir)
    folder.mkdir(parents=True, exist_ok=True)

    generated_at = datetime.now(timezone.utc)
    stamp = generated_at.strftime("%Y%m%d-%H%M%S-%f")

    report_id = f"API-SENTINEL-{stamp}"

    json_path = folder / f"apisentinel-{stamp}.json"
    md_path = folder / f"apisentinel-{stamp}.md"

    payload = build_json_report(
        findings=findings,
        generated_at=generated_at,
        report_id=report_id
    )

    json_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False),
        encoding="utf-8"
    )

    markdown = build_markdown_report(
        findings=findings,
        generated_at=generated_at,
        report_id=report_id,
        json_path=json_path,
        md_path=md_path
    )

    md_path.write_text(
        markdown,
        encoding="utf-8"
    )

    return json_path, md_path
