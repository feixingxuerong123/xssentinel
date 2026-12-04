"""JUnit XML: a CI verdict, one test case per XSS finding."""
from __future__ import annotations

from ..findings import CATEGORY_HYGIENE, finding_category


def build_junit(findings: list, target: str, meta: dict) -> str:
    """JUnit XML format for CI test-result display.

    Each finding becomes a <testcase> with a <failure> child.  CI systems
    (GitLab CI, Jenkins, GitHub Actions test reporters) render this as a
    failed test, making XSS findings visible directly in the CI pipeline
    UI without parsing the report file.
    """
    from xml.sax.saxutils import escape as xml_escape

    # Phase 411/421: a CI test result is a verdict, not a page audit.  Hygiene
    # notes are not test cases -- including them would show "tests: 3" for
    # one real finding plus two configuration notes.  Same rule as every other
    # surface: findings.finding_category.
    xss_findings = [f for f in findings
                    if finding_category(f) != CATEGORY_HYGIENE]
    total = len(xss_findings)
    failures = sum(1 for f in xss_findings
                   if (f.data if hasattr(f, "data") else f).get("severity")
                   in ("high", "critical"))
    errors = 0  # XSS findings are failures, not errors
    skipped = 0

    cases: list[str] = []
    for i, f in enumerate(xss_findings, 1):
        d = f.data if hasattr(f, "data") else f
        ftype = d.get("type", "unknown")
        param = d.get("param") or "(none)"
        severity = d.get("severity", "info")
        url = d.get("url") or target
        method = d.get("method", "GET")
        payload = d.get("payload") or ""
        detail = d.get("detail") or d.get("evidence") or ""

        # Test name: "xss_reflected_param_q"
        test_name = f"xss_{ftype}_{param}_{i}"
        classname = "XSSentinel"

        if severity in ("high", "critical"):
            # Failure with full detail.
            failure_msg = (
                f"[{severity.upper()}] {ftype} XSS on {method} {url} "
                f"param={param}\n"
                f"Payload: {payload}\n"
                f"Detail: {detail}"
            )
            cases.append(
                f'  <testcase name="{xml_escape(test_name)}" '
                f'classname="{xml_escape(classname)}" time="0">\n'
                f'    <failure type="{xml_escape(ftype + "_xss")}" '
                f'message="{xml_escape(f"[{severity}] {ftype} on {param}")}">\n'
                f'      {xml_escape(failure_msg)}\n'
                f'    </failure>\n'
                f'  </testcase>'
            )
        else:
            # Medium/low/info: report as skipped (not a hard failure).
            cases.append(
                f'  <testcase name="{xml_escape(test_name)}" '
                f'classname="{xml_escape(classname)}" time="0">\n'
                f'    <skipped type="{xml_escape(ftype + "_xss")}" '
                f'message="{xml_escape(f"[{severity}] {ftype} on {param}")}" />\n'
                f'  </testcase>'
            )

    # Build the full JUnit XML document.
    testsuite_name = f"XSSentinel scan: {target}"
    body = "\n".join(cases)
    return (
        f'<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<testsuites>\n'
        f'  <testsuite name="{xml_escape(testsuite_name)}" '
        f'tests="{total}" failures="{failures}" '
        f'errors="{errors}" skipped="{skipped}" '
        f'time="0">\n'
        f'{body}\n'
        f'  </testsuite>\n'
        f'</testsuites>\n'
    )
