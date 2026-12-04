"""Report generation: one module per output format.

The package is a pure split of the former ``core/report.py``; the public
surface (``build_*``, ``write_*_dir``, ``scan_status``) and the private helpers
that tests import are re-exported here, so
``from xssentinel.core.report import build_html`` is unchanged.
"""
from __future__ import annotations

from .common import (
    _log as _log,
    _esc as _esc,
    _safe_url as _safe_url,
    _sink_suffix as _sink_suffix,
    _tool_version as _tool_version,
    _finding_dict as _finding_dict,
    _INTEROP_TYPE_NAME as _INTEROP_TYPE_NAME,
    _interop_type_name as _interop_type_name,
    _NONQUERY_HEADER_RE as _NONQUERY_HEADER_RE,
    _NONQUERY_COOKIE_RE as _NONQUERY_COOKIE_RE,
    scan_status as scan_status,
)
from .html import build_html as build_html
from .structured import (
    build_json as build_json,
    build_csv as build_csv,
)
from .sarif import build_sarif as build_sarif
from .junit import build_junit as build_junit
from .markdown import (
    _md_cell as _md_cell,
    _md_fence as _md_fence,
    build_markdown as build_markdown,
)
from .burp import (
    _BURP_TYPE_CUSTOM as _BURP_TYPE_CUSTOM,
    _BURP_SEVERITY as _BURP_SEVERITY,
    _BURP_CONFIDENCE as _BURP_CONFIDENCE,
    _cdata as _cdata,
    _raw_request as _raw_request,
    build_burp_xml as build_burp_xml,
)
from .nuclei import (
    _MARKER_TOKEN_RE as _MARKER_TOKEN_RE,
    _matcher_skeleton as _matcher_skeleton,
    _nuclei_slug as _nuclei_slug,
    _nuclei_severity as _nuclei_severity,
    _request_target as _request_target,
    _nuclei_template as _nuclei_template,
    _yaml_dq as _yaml_dq,
    build_nuclei_yaml as build_nuclei_yaml,
    write_nuclei_dir as write_nuclei_dir,
)
from .poc import (
    _slug as _slug,
    write_poc_dir as write_poc_dir,
)

__all__ = [
    "build_html",
    "scan_status",
    "build_json",
    "build_csv",
    "build_sarif",
    "build_junit",
    "build_markdown",
    "build_burp_xml",
    "build_nuclei_yaml",
    "write_poc_dir",
    "write_nuclei_dir",
]
