#!/usr/bin/env python
"""XSSentinel CLI — comprehensive XSS detection.

Usage:
  python -m xssentinel -u https://target.com/search?q=test
  python -m xssentinel -u https://target.com/form --data "name=x&bio=y" -m POST
  python -m xssentinel -u https://target.com -c            # crawl + scan
  python -m xssentinel -u https://target.com --headless     # real-browser proof
  python -m xssentinel --config scan.json                   # load config file
  python -m xssentinel -u https://target.com --resume scan.ckpt.json
  python -m xssentinel --batch urls.txt -o reports/         # batch scan
  python -m xssentinel --verify-fix old_report.json -o verify.html  # re-test fixes
  python -m xssentinel --diff baseline.json current.json -o diff.html  # compare reports

Use only on systems you are authorized to test.
"""
from __future__ import annotations

import argparse
import os
import sys
from urllib.parse import urlparse

# Allow running as a module or script.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from xssentinel import __version__
from xssentinel.cli_output import (OutputPipeClosed, human,
                                   read_text_file, reset_human_stream,
                                   set_human_stream)
from xssentinel.core.requester import (DEFAULT_MAX_RESPONSE_BYTES,
                                       Requester, env_proxy_for)
from xssentinel.core.oob import make_listener, oob_callback_warning
from xssentinel.core.config import Config, ConfigError, save_config
from xssentinel.core.checkpoint import Checkpoint
from xssentinel.core.logger import configure_logging, get_logger
from xssentinel.core.fsutil import ensure_writable_temp
from xssentinel.core import report as reportmod

_log = get_logger("cli")


def _poc_dir_for(base: str, url: str) -> str:
    """Per-target PoC directory when one --poc-dir serves several targets.

    Phase 139: without this, a multi-target run would overwrite one
    ``reflected.html`` with the next target's.
    """
    import os
    import re as _re
    from urllib.parse import urlparse
    host = urlparse(url).netloc or "target"
    slug = _re.sub(r"[^A-Za-z0-9._-]+", "-", host).strip("-") or "target"
    return os.path.join(base, slug)


# Phase 43: sub-command + runner implementations live in cli_runner /
# cli_commands; re-exported here so `cli._run_async_batch`-style access
# in tests and downstream scripts keeps working unchanged.
from .cli_runner import (  # noqa: E402, F401  (re-export:tests 与下游脚本按 cli._run_* 访问)
    _build_progress, _do_login, _run_scan, _run_async_scan,
    _run_async_batch, _write_report)
from .cli_commands import (  # noqa: E402, F401  (re-export:同上)
    _run_self_test, _run_serve, _run_verify_fix, _run_diff,
    _run_passive_proxy, _run_marker_fuzz, _run_sandbox)


# Phase 33: scan-policy presets (ZAP-style Threshold/Strength analogue).
# Explicit CLI flags take precedence: the preset only fills parameters the
# user left unset (argparse defaults are None for policy-managed flags).
SCAN_POLICIES = {
    "quick": {"max_payloads": 6, "max_transforms": 4, "threads": 4},
    "normal": {"max_payloads": 14, "max_transforms": 12, "threads": 4},
    "deep": {"max_payloads": 30, "max_transforms": 20, "threads": 4},
}


def apply_scan_policy(args) -> None:
    """Fill policy-managed args (max_payloads/max_transforms/threads) from
    the selected preset unless the user set them explicitly."""
    pol = SCAN_POLICIES.get(getattr(args, "scan_policy", "normal"),
                            SCAN_POLICIES["normal"])
    for key, val in pol.items():
        if getattr(args, key, None) is None:
            setattr(args, key, val)


def _parse_kv(s: str) -> dict:
    out = {}
    if not s:
        return out
    for pair in s.split("&"):
        if "=" in pair:
            k, v = pair.split("=", 1)
            out[k] = v
        else:
            out[pair] = ""
    return out


def _jar_cookie_dicts(session) -> list[dict]:
    """Requester-jar cookies as the dicts the browser arm wants (Phase 289).

    The jar holds the operator's ``-b/--cookie`` entries AND form-login
    session cookies -- both belong in the real browser, not just in the
    HTTP layer.  The operator-cookie half is easy to forget: it is how a
    UI-state gate gets suppressed without any scanner code knowing the
    gate exists.  Measured on Juice Shop's API-only XSS challenge (#5):
    the product-details dialog that renders the stored description only
    opens on a card click, and a first-visit WELCOME dialog
    (``mat-dialog-container`` + ``.cdk-overlay-backdrop``) intercepts
    every pointer event on the search page -- so the click times out and
    the sink is invisible.  Dismissing the welcome dialog sets the
    cookie ``welcomebanner_status=dismiss``, and seeding that cookie via
    ``-b`` makes the click land: #5 then confirms as ``stored_dom``
    high/high browser-executed.  Same shape as ``--browser-local-storage``
    for SPA route guards (Phase 150) -- one more piece of operator
    knowledge the scanner turns into execution evidence.

    Shape note: the dicts keep ``domain``/``path`` as the jar has them;
    ``dom_engine._auth_cookie_dicts`` resolves the url-vs-path rule
    (Phase 174: they are mutually exclusive for Playwright).
    """
    if session is None:
        return []
    return [{"name": c.name, "value": c.value or "",
             "domain": c.domain or None, "path": c.path or "/"}
            for c in session.cookies]


#: Phase 344: `xssentinel <mode> ...` -- a name for each mutually exclusive
#: program mode.  The value is the flag that already selects that mode, so the
#: subcommand is pure sugar: it is stripped from argv before argparse sees it,
#: which is why every existing invocation keeps working byte for byte
#: (`xssentinel -u X` == `xssentinel scan -u X`, `xssentinel --serve` ==
#: `xssentinel serve`).
#:
#: Only PROGRAM modes get a name.  `--passive`, `--sandbox`, `--fuzz-body`,
#: `--verify-fix` and `--diff` are things `scan` does, not other programs, and
#: giving them names would imply they cannot be combined with scan flags.
_SUBCOMMANDS = {
    "scan": (),                     # the default; carries every other flag
    "serve": ("--serve",),
    "selftest": ("--self-test",),
    "mcp": ("--mcp",),
    # Phase 422: the Electron audit's input is a local application package,
    # not a URL, so it cannot be a flag on `scan` -- there is no target to
    # send requests to and no response to parse.  A fifth program mode.
    "audit-app": ("--audit-app",),
}

#: Modes whose selecting flag takes a VALUE.  ``serve``/``selftest``/``mcp``
#: use ``store_true`` so a following ``--help`` is never mistaken for a
#: value; ``audit-app`` takes a path, so ``_split_subcommand`` has to
#: special-case it or ``audit-app --help`` parses as ``--audit-app
#: "--help"`` and errors instead of printing help.
_VALUE_TAKING_MODES = {"audit-app"}

#: Phase 344 (part B): what each mode's `--help` is allowed to show.
#:
#: `scan` is deliberately absent: it is the full list, and that is correct --
#: scanning really does accept 157 flags.  The other three are small programs
#: that happened to grow up inside a scanner CLI, and dumping 650 lines of
#: crawl/payload options at someone who typed `serve --help` is the same
#: failure as the old flat help, just smaller.  Params are hidden by
#: `help=SUPPRESS`, which affects DISPLAY only: `xssentinel serve --port 8080
#: --headless` still parses both, it just does not advertise the second.
_MODE_VISIBLE = {
    "serve": {"serve", "host", "port", "api_key", "max_jobs", "use_flask",
              "db_path", "webhook_urls", "verbose", "log_level"},
    "selftest": {"self_test", "verbose", "log_level"},
    "mcp": {"mcp", "verbose", "log_level"},
    # Phase 422: the audit reads local files and makes no request, so the
    # only flags worth advertising are the target and the two output knobs.
    # Phase 423 adds --reachability to the same mode.
    "audit-app": {"audit_app", "reachability", "format", "output",
                  "verbose", "log_level"},
}

_MODE_META = {
    "scan": (
        "Comprehensive XSS detection framework",
        "Where to look ({flags} flags below -- start from the group, not the top):\n"
        "  scan basics       Target / HTTP / Crawl\n"
        "  what gets tested  Detection / Blind & Stored XSS\n"
        "  logged-in scans   Authentication\n"
        "  reports + CI      Output / Config & Resume  (-f sarif, --exit-code)\n"
        "  traffic capture   Passive proxy\n"
        "  no scan at all    Fast checks\n"
        "Grep it instead of scrolling:  xssentinel --help | grep -i cookie\n"
        "\n"
        "Examples:\n"
        "  xssentinel -u 'https://t.com/search?q=test'\n"
        "  xssentinel -u https://t.com -c --crawl-depth 3\n"
        "  xssentinel --config scan.json\n"
        "  xssentinel -u https://t.com --resume scan.ckpt.json\n"
        "  xssentinel --batch urls.txt -o reports/\n"
        "  xssentinel --self-test            # validate all detection layers\n",
    ),
    "serve": (
        "XSSentinel REST API server -- submit scans over HTTP, poll for results",
        "Examples:\n"
        "  xssentinel serve\n"
        "  xssentinel serve --host 0.0.0.0 --port 8000 --api-key SECRET\n"
        "  xssentinel serve --db xssentinel.db     # jobs survive restarts\n"
        "  xssentinel serve --webhook https://hooks.example.com/xss\n"
        "\n"
        "Endpoints: POST /api/v1/scans, GET /api/v1/scans/{id}\n"
        "Equivalent to: xssentinel --serve ...\n",
    ),
    "selftest": (
        "Validate every detection layer against the built-in fixtures",
        "Examples:\n"
        "  xssentinel selftest\n"
        "\n"
        "Runs the layer-by-layer self-test and prints ALL CHECKS PASSED or the\n"
        "failing layer.  No target and no network needed.\n"
        "Equivalent to: xssentinel --self-test\n",
    ),
    "mcp": (
        "MCP (Model Context Protocol) stdio server -- lets an agent drive the scanner",
        "Run it directly:\n"
        "  xssentinel mcp\n"
        "\n"
        "Or add it to an MCP client as:\n"
        "  command: xssentinel\n"
        "  args: [\"mcp\"]\n"
        "\n"
        "JSON-RPC over stdin/stdout, one message per line.  Targets arrive in\n"
        "tool calls, not argv, so target flags are meaningless here.\n"
        "Equivalent to: xssentinel --mcp\n",
    ),
    "audit-app": (
        "Audit a desktop client's renderer configuration for XSS escalation "
        "paths",
        "Examples:\n"
        "  xssentinel audit-app 'C:/Program Files/App/resources/app.asar'\n"
        "  xssentinel audit-app ./unpacked-app -f json -o audit.json\n"
        "\n"
        "Takes an .asar archive or an unpacked resources/app directory and\n"
        "reports the webPreferences flags that let a renderer reach Node.\n"
        "Reads local files only: no request is made, nothing is executed.\n"
        "\n"
        "This is a CONFIGURATION audit, not a proven XSS.  A dangerous\n"
        "webPreferences means the renderer can escalate; it does not prove\n"
        "attacker-controlled bytes reach it.  Every finding is\n"
        "evidence_class=static-config.\n"
        "\n"
        "Exit codes: 0 nothing found, 1 findings, 2 target unreadable.\n"
        "Equivalent to: xssentinel --audit-app <path>\n",
    ),
}


def build_parser(mode: str = "scan"):
    """Build the CLI parser for one program mode.

    ``mode`` only changes what `--help` SHOWS and the description line; the
    accepted flag set is identical in every mode.  Hiding is done with
    ``help=SUPPRESS`` on the argument, which argparse applies to display only,
    so no invocation that works today stops working.
    """
    description, epilog = _MODE_META.get(mode, _MODE_META["scan"])
    ap = argparse.ArgumentParser(
        prog="xssentinel",
        description=description,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=epilog)
    # Phase 360: version discovery is table stakes for wrappers/CI/package
    # managers.  Reading __version__ keeps it single-sourced with the
    # CHANGELOG gate (test_doc_gate_parity).
    ap.add_argument("-V", "--version", action="version",
                    version=f"xssentinel {__version__}",
                    help="show program's version number and exit")
    _add_tgt_args(ap)
    _add_http_args(ap)
    _add_crawl_args(ap)
    _add_det_args(ap)
    _add_bs_args(ap)
    _add_auth_args(ap)
    _add_cfg_args(ap)
    _add_out_args(ap)
    _add_ai_args(ap)
    _add_passive_args(ap)
    _add_grep_args(ap)

    # Phase 344 (part B): narrow `--help` to the flags this mode actually
    # uses.  `help=SUPPRESS` is a display switch -- the flag still parses, so
    # `xssentinel serve --headless` keeps working even though serve's help no
    # longer advertises it.  Modes with no entry in _MODE_VISIBLE (i.e. scan)
    # show everything, which is correct: scanning really does take 157 flags.
    visible = _MODE_VISIBLE.get(mode)
    if visible is not None:
        for _a in ap._actions:
            if _a.dest in visible or _a.dest == "help":
                continue
            _a.help = argparse.SUPPRESS
    # Fill the flag count AFTER every group exists.  A hard-coded number in
    # help text rots exactly like the benchmark slice size did (192 -> 194
    # went unnoticed for weeks), and this one is quoted to the user on every
    # `--help`.  Counted by `dest`, not by option string: `-u/--url` is one
    # flag, and quoting the option-string total (169) would overstate the list
    # the reader is looking at.  Counted after hiding, so the number matches
    # the list actually printed.
    n_flags = len({a.dest for a in ap._actions
                   if a.option_strings and a.help is not argparse.SUPPRESS})
    ap.epilog = ap.epilog.replace("{flags}", str(n_flags))
    return ap


def _add_tgt_args(ap):
    """Register the arguments of one argparse group."""
    # Target
    g_tgt = ap.add_argument_group("Target")
    g_tgt.add_argument("-u", "--url", help="Target URL")
    g_tgt.add_argument("-m", "--method", default="GET", choices=["GET", "POST"])
    g_tgt.add_argument("-d", "--data", default="",
                       help="POST body / GET params as key=value&...")
    g_tgt.add_argument("--batch", default=None,
                       help="File of URLs to scan (one per line, # = comment)")
    g_tgt.add_argument("--batch-stdin", action="store_true",
                       help="Read URLs from stdin (pipe mode, one per line,"
                            " # = comment).  Pairs with -o DIR for per-target"
                            " reports; empty lines/comments ignored.")
    g_tgt.add_argument("--har", default=None, metavar="FILE",
                       help="Import scan targets from a HAR (HTTP Archive)"
                            " file -- every request the browser/app made is"
                            " a real endpoint to probe.  Method, form/JSON"
                            " body, cookies and auth headers are carried"
                            " into each scan; pairs with -o DIR.")
    g_tgt.add_argument("--openapi", default=None, metavar="FILE",
                       help="Import scan targets from an OpenAPI/Swagger"
                            " spec (JSON) -- the documented API contract:"
                            " every path+operation becomes an endpoint to"
                            " probe, including routes the browser never hit."
                            " Path templates are resolved to sample URLs,"
                            " form/JSON bodies built from schemas, apiKey/"
                            " bearer security added as headers; pairs with"
                            " -o DIR.")
    g_tgt.add_argument("--sitemap", default=None, metavar="URL_OR_FILE",
                       help="Import scan targets from a sitemap (Phase 184,"
                            " DalFox parity): sitemap index (children"
                            " fetched recursively, capped), urlset, or"
                            " plain-text sitemap.txt.  Accepts an http(s)"
                            " URL or a local file.  <loc> entries outside"
                            " the sitemap's own host follow the HAR scope"
                            " rules (dropped unless --allow-host /"
                            " --allow-any-host); pairs with -o DIR.")
    g_tgt.add_argument("--wayback", default=None, metavar="DOMAIN_OR_URL",
                       help="Import scan targets from the Internet Archive"
                            " CDX API (Phase 188, gau/waymore parity): every"
                            " historically-crawled URL of DOMAIN_OR_URL"
                            " becomes a target; a path prefix narrows the"
                            " match (example.com/app).  URLs outside the"
                            " named host follow the HAR scope rules (dropped"
                            " unless --allow-host / --allow-any-host);"
                            " pairs with -o DIR.")
    g_tgt.add_argument("--gql", default=None, metavar="ENDPOINT_URL",
                       help="Introspect a GraphQL endpoint and feed the"
                            " schema to the scanner (Phase 195, inQL"
                            " parity): mutation arguments, input-object"
                            " fields and query arguments (String-typed"
                            " first) merge into the param-mining wordlist,"
                            " and the endpoint itself becomes a scan"
                            " target.  Pairs with --stored-view for"
                            " stored-XSS verification of API writes.")
    # Phase 176l: authorization scope for IMPORTED targets.  A browser HAR
    # carries the site's CDN / analytics / SSO / ad domains next to the app, and
    # those are other people's systems.  Payloads must never reach them just
    # because they appeared in a file.
    g_tgt.add_argument("--allow-host", dest="allow_host", action="append",
                       default=[], metavar="HOST",
                       help="Add HOST to the scan scope (repeatable). Applies to"
                            " hosts imported by --har/--openapi, which are"
                            " otherwise dropped unless they match a host you"
                            " named with -u/--batch. Use '.example.com' to mean"
                            " the whole domain.")
    g_tgt.add_argument("--allow-any-host", dest="allow_any_host",
                       action="store_true",
                       help="Disable the imported-host scope check. Only for"
                            " specs/HARs you are authorized to hit in full;"
                            " prints the full host set it is about to probe.")
    g_tgt.add_argument("--self-test", action="store_true",
                       help="Start the local vuln server and run the full "
                            "self-test suite to validate every detection layer")
    # Phase 422: the Electron client audit.  Takes a PATH, not a URL -- its
    # input is a local application package, so it cannot ride on -u.
    g_tgt.add_argument("--audit-app", dest="audit_app", default=None,
                       metavar="PATH",
                       help="Audit an Electron client's webPreferences for "
                            "renderer-to-Node escalation paths. PATH is an "
                            ".asar archive or an unpacked resources/app "
                            "directory. Reads files only; makes no request "
                            "and executes nothing. Equivalent to "
                            "`xssentinel audit-app PATH`")
    # Phase 423: correlate entry points with the dangerous renderers above.
    # A second section, not a replacement -- see cli_audit_app.
    g_tgt.add_argument("--reachability", action="store_true",
                       help="With --audit-app: also report externally "
                            "reachable entry points (deep link / open-url / "
                            "second-instance) that correlate with a "
                            "dangerous renderer. Findings are "
                            "evidence_class=entrypoint-correlated: the "
                            "path is architecturally present, NOT proven "
                            "exploitable")
    g_tgt.add_argument("--fuzz-body", dest="fuzz_body", default=None,
                       help="Marker-injection mode: body template "
                            "containing the marker token (inline text or "
                            "@file); every marker occurrence is replaced "
                            "with each payload.  Use with -m POST.")
    g_tgt.add_argument("--fuzz-marker", dest="fuzz_marker", default="FUZZ",
                       help="Marker token in --fuzz-body (default FUZZ)")
    g_tgt.add_argument("--fuzz-max", dest="fuzz_max", type=int, default=20,
                       help="Max payloads to send in marker-fuzz mode")
    # Phase 169: offline HTML sandbox -- answer "does this payload actually
    # execute, and in which reflection context" without a target or a browser.
    g_tgt.add_argument("--sandbox", dest="sandbox", default=None, metavar="PAYLOAD",
                       help="Offline payload trial: run PAYLOAD through the "
                            "pure-Python HTML sandbox across every reflection "
                            "context and report live / inert / unknown.  No "
                            "network, no browser, ~microseconds per case.")
    g_tgt.add_argument("--sandbox-host", dest="sandbox_host", default="all",
                       help="Reflection context for --sandbox: one of the "
                            "context names (text, attr_dq, title, svg_style, "
                            "script_block, ...) or 'all' for the full matrix "
                            "(--sandbox-hosts lists them)")
    g_tgt.add_argument("--sandbox-hosts", dest="sandbox_hosts", action="store_true",
                       help="List the available --sandbox-host context names and exit")
    g_tgt.add_argument("--sandbox-response", dest="sandbox_response", default=None,
                       help="Judge a saved response body (file, or - for stdin) "
                            "instead of a synthetic host: was the token that "
                            "came back actually executable?")
    g_tgt.add_argument("--sandbox-token", dest="sandbox_token", default="",
                       help="Marker to look for in --sandbox-response "
                            "(default: the payload itself)")
    g_tgt.add_argument("--sandbox-roundtrip", dest="sandbox_roundtrip",
                       action="store_true",
                       help="Also parse -> serialise -> re-parse, i.e. ask "
                            "whether the payload becomes live only after the "
                            "browser mutates it (mutation XSS)")
    g_tgt.add_argument("--sandbox-sink", dest="sandbox_sink", default="both",
                       choices=["parser", "innerhtml", "both"],
                       help="Which sink to ask about: the parser (bytes the "
                            "server reflected) or innerHTML (a client-side "
                            "template re-parsing them).  Default both.")
    g_tgt.add_argument("--raw-request", dest="raw_request", default=None,
                       help="Scan a raw HTTP request file (Burp/ZAP "
                            "'copy as raw' format).  Method, URL (from "
                            "Host), headers, cookies and body all flow "
                            "into the normal scan pipeline.")
    g_tgt.add_argument("--bav", action="store_true",
                       help="BAV follow-up: on hidden-param miner hits, "
                            "also probe the same parameter for SSTI / "
                            "open-redirect / CRLF (adds up to 3 requests "
                            "per interesting param)")
    g_tgt.add_argument("--verify-fix", dest="verify_fix", default=None,
                       help="Re-verify findings from a previous JSON report "
                            "(e.g. report.json). Replays each original payload "
                            "and reports fixed / still_vuln / error / skipped. "
                            "Pair with -o and -f (html or json) for the output.")
    g_tgt.add_argument("--diff", dest="diff", nargs=2, default=None,
                       metavar=("BASELINE", "CURRENT"),
                       help="Compare two JSON scan reports and emit a diff "
                            "report (new / fixed / regressed / unchanged). "
                            "CI verdict: FAIL if new or regressed findings "
                            "exist. Pair with -o and -f (html or json).")
    g_tgt.add_argument("--serve", action="store_true",
                       help="Start the REST API server (microservice mode). "
                            "Clients submit scans via POST /api/v1/scans and "
                            "poll status via GET /api/v1/scans/{id}.  Pair "
                            "with --host, --port, and optionally --api-key.")
    g_tgt.add_argument("--host", default="127.0.0.1",
                       help="Bind address for --serve (default: 127.0.0.1; "
                            "use 0.0.0.0 to expose externally)")
    g_tgt.add_argument("--port", type=int, default=8000,
                       help="Bind port for --serve (default: 8000)")
    g_tgt.add_argument("--api-key", dest="api_key", default=None,
                       help="Require X-API-Key header for --serve API calls. "
                            "If omitted, the API is open (use only on a "
                            "trusted network).")
    g_tgt.add_argument("--max-jobs", dest="max_jobs", type=int, default=200,
                       help="Max scan jobs to retain in --serve memory "
                            "(oldest terminal jobs evicted first; default 200)")
    g_tgt.add_argument("--use-flask", dest="use_flask", action="store_true",
                       help="Use the Flask backend for --serve instead of "
                            "the stdlib server (requires flask to be installed)")
    g_tgt.add_argument("--db", dest="db_path", default=None,
                       help="SQLite database path for --serve persistence. "
                            "When set, scan jobs survive process restarts: "
                            "terminal jobs are reloaded on startup, and "
                            "any job that was RUNNING when the previous "
                            "process died is marked FAILED.  Example: "
                            "--db xssentinel.db")
    g_tgt.add_argument("--mcp", action="store_true",
                       help="Run as an MCP (Model Context Protocol) stdio "
                            "server (Phase 189, dalfox v3 parity): expose "
                            "xssentinel_scan as a tool for LLM agents. "
                            "JSON-RPC over stdin/stdout, one message per "
                            "line; ignores -u/--batch and other target "
                            "flags. Add to an MCP client with: "
                            "xssentinel --mcp")
    g_tgt.add_argument("--webhook", dest="webhook_urls", action="append",
                       default=[],
                       help="Webhook URL to notify on scan completion "
                            "(repeatable).  POSTs a JSON payload with "
                            "scan_id, state, finding_count, etc. to each "
                            "URL when a scan reaches a terminal state. "
                            "Pair with --webhook-secret for HMAC signing.")
    g_tgt.add_argument("--webhook-secret", dest="webhook_secret", default=None,
                       help="Shared secret for HMAC-signing webhook "
                            "deliveries.  When set, each webhook request "
                            "includes 'X-XSSentinel-Signature: sha256=<hex>'.")


def _add_http_args(ap):
    """Register the arguments of one argparse group."""
    # HTTP
    g_http = ap.add_argument_group("HTTP")
    g_http.add_argument("-H", "--header", action="append", default=[],
                        help="Extra header 'Name: Value' (repeatable)")
    g_http.add_argument("-b", "--cookie", default="", help="Cookie string")
    g_http.add_argument("-x", "--proxy", default=None, help="HTTP/HTTPS proxy")
    g_http.add_argument("--timeout", type=int, default=15)
    g_http.add_argument("--no-verify-ssl", action="store_true")
    g_http.add_argument("--rate-limit", type=float, default=0,
                        help="Max requests/sec for the WHOLE scan (0 = "
                             "unlimited). Shared by every worker thread and "
                             "every clone, so --threads does not multiply it. "
                             "Keeps the scanner polite on sensitive targets.")
    g_http.add_argument("--max-response-bytes", dest="max_response_bytes",
                        type=int,
                        default=DEFAULT_MAX_RESPONSE_BYTES,
                        help=f"Bytes of response body to read per request "
                             f"(default {DEFAULT_MAX_RESPONSE_BYTES}, 0 = "
                             "unlimited). Stops a huge export/download endpoint"
                             " from OOMing the scan; a body cut this short is"
                             " counted as responses_truncated in the report,"
                             " because a reflection past the cap is invisible,"
                             " not absent.")
    g_http.add_argument("--max-requests", dest="max_requests", type=int,
                        default=None,
                        help="Stop the scan after this many outgoing "
                             "requests (compliance guardrail for "
                             "authorized-testing scope). Default: unlimited.")
    g_http.add_argument("--max-requests-per-endpoint",
                        dest="max_requests_per_endpoint", type=int,
                        default=None,
                        help="Stop scanning an endpoint after this many "
                             "requests (default: unlimited).")
    g_http.add_argument("--breaker-threshold", dest="breaker_threshold",
                        type=int, default=25,
                        help="Circuit breaker: stop the scan after this "
                             "many 5xx/429 responses within a 2-minute "
                             "window (target down / blocking us). "
                             "0 disables. Default: 25.")
    # Stealth (pentest-readiness): the default UA identifies the tool and
    # the request markers (xssm_/xssp_/...) are recognizable in SIEM logs.
    g_http.add_argument("--user-agent", dest="user_agent", default=None,
                        help="Override the User-Agent header (default: "
                             "Chrome-shaped with an XSSentinel token). "
                             "Use a real browser UA on assessments.")
    g_http.add_argument("--random-agent", dest="random_agent",
                        action="store_true",
                        help="Rotate the User-Agent per scan from a small "
                             "pool of common browser UAs.")
    g_http.add_argument("--marker-prefix", dest="marker_prefix", default=None,
                        help="Custom prefix for request markers (default "
                             "xssm_/xssp_/...). Markers are visible in "
                             "target logs; a neutral prefix (e.g. 'q_') "
                             "reduces fingerprinting.")
    # Phase 51: the remaining stealth gaps from the pentest audit -- no
    # egress rotation, no header rotation, no pacing jitter.
    g_http.add_argument("--proxy-list", dest="proxy_list", default=None,
                        metavar="LIST",
                        help="Rotate egress: comma-separated proxies or a "
                             "file path (one per line, # comments). Dead "
                             "relays are evicted from rotation.")
    g_http.add_argument("--rotate-headers", dest="rotate_headers",
                        action="store_true",
                        help="Vary browser-consistent headers per request "
                             "(Accept-Language / Sec-Fetch-*, pinned to the "
                             "session UA family).")
    g_http.add_argument("--jitter-ratio", dest="jitter_ratio", type=float,
                        default=0.0, metavar="R",
                        help="Randomise pacing by +/- R (0-1) so the request "
                             "stream is not metronomic. Needs --rate-limit; "
                             "0 (default) keeps a fixed interval.")


def _add_crawl_args(ap):
    """Register the arguments of one argparse group."""
    # Crawl
    g_crawl = ap.add_argument_group("Crawl")
    g_crawl.add_argument("-c", "--crawl", action="store_true",
                         help="Crawl forms/links")
    g_crawl.add_argument("--crawl-depth", type=int, default=2)
    g_crawl.add_argument("--crawl-engine", dest="crawl_engine",
                         choices=["auto", "spa", "static"], default="auto",
                         help="Crawler engine: 'auto' uses Playwright SPA "
                              "crawler when available (handles client-side "
                              "routing, XHR interception, lazy-loaded routes); "
                              "'spa' forces it (degrades to static if "
                              "Playwright missing); 'static' uses legacy "
                              "BeautifulSoup crawler (default: auto)")
    g_crawl.add_argument("--scope", default=None,
                         help="Crawl scope prefix (default: same-origin only)")
    g_crawl.add_argument("--stop-at-cross-origin", dest="stop_at_cross_origin",
                         action="store_true",
                         help="Authorization boundary: refuse to FOLLOW a "
                              "redirect that leaves the origins you named "
                              "(the scanned page's Location: header then cannot "
                              "drag payloads onto somebody else's host). "
                              "Default off -- redirects keep being followed, as "
                              "before; operator credentials are withheld from "
                              "off-origin hops either way (Phase 189). Sync "
                              "engine only: aiohttp gives no way to abort a "
                              "chain mid-loop, so --async keeps scrubbing "
                              "secrets but still follows.")


def _add_det_args(ap):
    """Register the arguments of one argparse group."""
    # Detection
    g_det = ap.add_argument_group("Detection")
    g_det.add_argument("--headless", action="store_true",
                       help="Real-browser confirmation (needs playwright)")
    g_det.add_argument("--dom-engine", dest="dom_engine",
                       choices=["auto", "playwright", "static", "off"],
                       default="auto",
                       help=("DOM-XSS engine mode: auto (default) uses a real "
                             "browser with static fallback, playwright forces "
                             "it, static is heuristics only, off disables the "
                             "DOM layer entirely (same value the MCP tool "
                             "schema accepts)"))
    g_det.add_argument("--skip-param", default=None, metavar="A,B,C",
                       help="Comma-separated parameter names to skip"
                            " entirely (case-insensitive; DalFox parity):"
                            " not probed by L1/L2 and excluded from"
                            " hidden-param mining.  Mining additionally"
                            " skips common tracking params (utm_*, gclid,"
                            " fbclid, ...) by default -- declared page"
                            " params are always probed regardless.")
    g_det.add_argument("--scan-policy", choices=["quick", "normal", "deep"],
                       default="normal",
                       help="Scan policy preset (ZAP-style): quick=fast "
                            "low-budget pass, normal=balanced (default), "
                            "deep=maximum coverage. Explicit flags override.")
    g_det.add_argument("--max-transforms", type=int, default=None)
    g_det.add_argument("--fuzz", action="store_true",
                       help="Enable fuzzer mode: triage params with response-difference scoring before deep payload testing (reduces request count on large targets)")
    g_det.add_argument("--fuzz-top-n", type=int, default=5,
                       help="Max params to deep-test after fuzzer triage (default 5)")
    g_det.add_argument("--async", dest="async_mode", action="store_true",
                       help="Use async scanner (aiohttp) for high-throughput multi-target scans")
    g_det.add_argument("--require-async", dest="require_async",
                       action="store_true",
                       help="Implies --async. Exit 3 instead of silently "
                            "falling back to the sync engine when aiohttp is "
                            "missing (use this in pipelines that must know "
                            "which engine produced the artifact)")
    g_det.add_argument("--max-payloads", type=int, default=None)
    g_det.add_argument("--threads", type=int, default=None)
    g_det.add_argument("--batch-workers", type=int, default=1,
                       help="Concurrent targets for multi-target runs "
                            "(--batch / --batch-stdin / --har / --openapi). "
                            "Default 1 = sequential, byte-identical to "
                            "previous releases.  The rate limit and the "
                            "request budget stay global (shared).")
    g_det.add_argument("--custom-payloads", default=None,
                       help="File of custom payloads to append to the corpus")
    g_det.add_argument("--nuclei-dast", dest="nuclei_dast", default=None,
                       help="nuclei dast template file or directory "
                            "(e.g. ~/nuclei-templates/dast): XSS-relevant "
                            "literal payloads are extracted into the "
                            "custom-payload channel behind the context-"
                            "matched ladder (Phase 322; templates are NOT "
                            "executed -- matchers/OOB payloads skipped "
                            "honestly; requires pyyaml)")
    g_det.add_argument("--json", dest="json_body", action="store_true",
                       help="Treat -d as a JSON document (application/json "
                            "body). Auto-detected when -d starts with '{'; "
                            "body params are tested at every leaf of the "
                            "document (deep nested coverage).")
    g_det.add_argument("--scenarios", default=None,
                       help="JSON file of declarative multi-step detection "
                            "scenarios (stored flows etc.), or 'builtin' "
                            "for the shipped formal corpus "
                            "data/scenarios.json (Phase 322; minimal "
                            "sample: scenarios.example.json)")
    # Phase 53: XS-Leaks surface audit (opt-in -- records a low finding on
    # pages that set no cross-origin isolation / framing headers).
    g_det.add_argument("--audit-xs-leaks", dest="xsleak_audit",
                       action="store_true",
                       help="Audit pages for a missing XS-Leaks surface "
                            "(COOP/CORP/COEP/frame guards all absent -> low "
                            "xs_leak_surface finding per origin)")
    g_det.add_argument("--param-wordlist", dest="param_wordlist", default=None,
                       help="Extra hidden-parameter name candidates, one "
                            "per line (# comments). Prepended to the "
                            "built-in list for --fuzz triage and crawl-time "
                            "param mining.")
    g_det.add_argument("--discover", action="store_true",
                       help="Browser-rendered input discovery (Phase 196):"
                            " render the target once in the headless"
                            " browser; SPA form-field names merge into the"
                            " mining wordlist and the same-origin API"
                            " endpoints the page itself fetched are scanned"
                            " after the main target (bounded).  Requires"
                            " playwright; sync engine only.")
    g_det.add_argument("--spa-write-faces", dest="spa_write_faces",
                       action="store_true",
                       help="With --discover: drive the rendered SPA's own "
                            "UI (fill every text control with a marker, "
                            "click ONE submit-like button outside the nav "
                            "and off the deny list) and treat the requests "
                            "whose BODY carries the marker as OBSERVED write "
                            "faces, then run the stored round-trip over "
                            "them (Phase 241).  OFF by default: clicking a "
                            "real app's UI has side effects.  Sync engine "
                            "only.")
    g_det.add_argument("--upload-field", dest="upload_field", default=None,
                       action="append",
                       help="Name of a file-upload form field to multipart-"
                            "probe on POST endpoints (multipart filename "
                            "XSS; repeatable). Filenames carry payloads; a "
                            "filename echoed unencoded by the app is "
                            "reported as upload_xss, a stored file served "
                            "back as stored_upload.")
    g_det.add_argument("--poc-auth", dest="poc_include_auth",
                       action="store_true",
                       help="Embed the scan session's credentials (cookies "
                            "AND replay-worthy headers like Authorization / "
                            "X-API-Key) into curl PoCs. OFF by default so "
                            "shared reports do not leak the tester's "
                            "authenticated session.")
    g_det.add_argument("--poc-verify", dest="poc_verify",
                       action="store_true", default=True,
                       help="Phase 135: replay each finding's own PoC once "
                            "and record whether it reproduced "
                            "(finding.poc_verified / poc_verify). ON by "
                            "default: it is one request per confirmed "
                            "finding, and it is the difference between a "
                            "PoC that works and one that does not.")
    g_det.add_argument("--no-poc-verify", dest="poc_verify",
                       action="store_false",
                       help="Skip the PoC self-check (no extra request per "
                            "finding).")


def _add_bs_args(ap):
    """Register the arguments of one argparse group."""
    # Blind / Stored
    g_bs = ap.add_argument_group("Blind / Stored XSS")
    g_bs.add_argument("--oob", choices=["self", "interactsh"], default=None,
                      help="Blind-XSS OOB callback mode")
    g_bs.add_argument("--oob-host", dest="oob_host", default=None,
                      help="Phase 134: host (name or IP) that goes into the "
                           "callback URL -- i.e. what the VICTIM's browser "
                           "must be able to reach. Required when "
                           "--oob self scans a remote target: the default "
                           "127.0.0.1 points the beacon at the victim's own "
                           "loopback, so nothing ever comes back. The port "
                           "must be reachable too (forward/NAT it here).")
    g_bs.add_argument("--oob-bind", dest="oob_bind", default=None,
                      help="Phase 134: local interface the self-hosted "
                           "listener binds (default: 127.0.0.1, or 0.0.0.0 "
                           "when --oob-host is given).")
    g_bs.add_argument("--oob-port", dest="oob_port", type=int, default=None,
                      help="Phase 134: local port for the self-hosted "
                           "listener (default 8900).")
    g_bs.add_argument("--oob-timeout", type=float, default=12,
                      help="OOB callback collection window in seconds "
                           "(default 12). Realistic blind-XSS (admin views "
                           "a page later) needs minutes -- raise it or pair "
                           "with --oob-keep-listening.")
    g_bs.add_argument("--oob-keep-listening", dest="oob_keep_listening",
                      action="store_true",
                      help="Keep the OOB listener armed after the first "
                           "collection and retain un-confirmed injections, "
                           "so late callbacks (hours later) can still be "
                           "attributed by a follow-up collect.")
    g_bs.add_argument("--stored-fresh-session",
                      dest="stored_fresh_session", action="store_true",
                      help="Confirm stored-XSS findings from a fresh "
                           "cookie-free viewer session (independent visitor) "
                           "instead of the scan session. Without it, a "
                           "same-page self-view is only reported at "
                           "confidence=medium.")
    g_bs.add_argument("--stored-inject", default=None,
                      help="Stored-XSS inject URL (POST)")
    g_bs.add_argument("--no-stored-auto", dest="stored_auto",
                      action="store_false", default=True,
                      help="Disable automatic stored-XSS viewer discovery "
                           "(sync engine). By default each scanned HTML page's "
                           "same-origin POST forms are exercised, the POST "
                           "redirect and viewer-shaped links are followed, and "
                           "the rendering site is located by ETag/Last-Modified/"
                           "body-digest diff + token polling. Explicit "
                           "--stored-inject implies off.")
    g_bs.add_argument("--stored-view", default=None,
                      help="Stored-XSS view URL")
    g_bs.add_argument("--stored-param", default="q")
    g_bs.add_argument("--stored-method", dest="stored_method", default="POST",
                      choices=["GET", "POST", "PUT", "PATCH"],
                      help="HTTP method for the stored injection (default "
                           "POST). GET writes exist: Juice Shop persists the "
                           "True-Client-IP header via GET /rest/saveLoginIp. "
                           "PUT/PATCH are REST update writes (Juice Shop's "
                           "API-only XSS is PUT /api/Products/:id) and carry "
                           "their payload in the body exactly like POST.")
    g_bs.add_argument("--stored-view-click", dest="stored_view_click",
                      action="append", default=None, metavar="SELECTOR",
                      help="After the browser loads --stored-view, click "
                           "this CSS selector before observing sinks. For "
                           "views that render the stored value only after an "
                           "interaction (a product-details dialog, a drawer, "
                           "an accordion row). Repeat the flag to click a "
                           "SEQUENCE (e.g. 'Next page' twice for a paginated "
                           "table). Each click runs once, right "
                           "after the first navigation.")
    g_bs.add_argument("--stored-json", dest="stored_json",
                      action="store_true",
                      help="Send the stored injection as a JSON document "
                           "({\"<param>\": payload, ...}) instead of a form "
                           "body. For write APIs that only parse "
                           "application/json (POST /api/Feedbacks, "
                           "/api/Reviews, ...). Pair with a view URL that "
                           "can read the value back; --stored-dom implies it.")
    g_bs.add_argument("--stored-header", dest="stored_header", default=None,
                      metavar="NAME",
                      help="Send the stored payload in this REQUEST HEADER "
                           "instead of the body or query (True-Client-IP, "
                           "X-Forwarded-For, Referer, ...). For endpoints "
                           "that persist a header value; --stored-param is "
                           "then ignored and companion --stored-extra fields "
                           "still ride in a POST body.")
    g_bs.add_argument("--stored-dom", dest="stored_dom", action="store_true",
                      help="Verify the stored payload by RENDERING the view "
                           "page in the real browser instead of matching the "
                           "HTTP text (SPA shape: the view fetches the stored "
                           "value client-side, so the view HTML never "
                           "contains it). Submits both a form-encoded and a "
                           "JSON body variant. Requires --stored-inject.")
    g_bs.add_argument("--stored-extra", dest="stored_extra", action="append",
                      default=[], metavar="K=V",
                      help="Companion POST field the write endpoint demands "
                           "(password, csrf, captcha, ...); repeatable. "
                           "The payload always rides in --stored-param.")
    g_bs.add_argument("--stored-archive-entry", dest="stored_archive_entry",
                      default=None, metavar="PATH",
                      help="Switch the stored write carrier to an ARCHIVE "
                           "(zip-slip): the payload becomes the bytes of a "
                           "file inside an in-memory zip, and this PATH is "
                           "the zip's single entry name verbatim -- e.g. "
                           "../../app/views/promo.pug for an upload endpoint "
                           "that extracts archives without sanitising entry "
                           "names. The traversal lives only in the entry "
                           "name; the multipart filename stays clean. "
                           "Requires --stored-dom (the browser arm confirms "
                           "execution) and is opt-in because overwriting is "
                           "REPLACE semantics -- back up the target file "
                           "first.")
    g_bs.add_argument("--stored-file-field", dest="stored_file_field",
                      default="file", metavar="NAME",
                      help="Multipart field name for --stored-archive-entry "
                           "(default: file).")
    # Second-order XSS (Phase 21-4): inject at A, crawl to discover B.
    g_bs.add_argument("--second-order-inject", default=None,
                      help="Second-order XSS inject URL (inject A, crawl B)")
    g_bs.add_argument("--second-order-param", default="q",
                      help="Param name for second-order injection")
    g_bs.add_argument("--second-order-method", default="POST",
                      choices=["GET", "POST"],
                      help="HTTP method for second-order injection")
    g_bs.add_argument("--second-order-start", default=None,
                      help="Crawl start URL for viewer discovery "
                           "(defaults to the inject URL)")
    g_bs.add_argument("--second-order-viewers", default=None,
                      help="Comma-separated explicit viewer URLs "
                           "(skips crawling)")


def _add_auth_args(ap):
    """Register the arguments of one argparse group."""
    # Auth
    g_auth = ap.add_argument_group("Authentication")
    g_auth.add_argument("--login-url", default=None,
                        help="Login form URL (pre-scan auth)")
    g_auth.add_argument("--login-user", default=None, help="Login username")
    g_auth.add_argument("--login-pass", default=None, help="Login password")
    g_auth.add_argument("--login-field-user", default="username",
                        help="Login form username field name")
    g_auth.add_argument("--login-field-pass", default="password",
                        help="Login form password field name")
    g_auth.add_argument("--login-csrf-field", default="csrf_token",
                        help="Login form CSRF token field name")
    g_auth.add_argument("--login-success-marker", default=None,
                        help="Substring expected in the response after a "
                             "successful form login (e.g. 'Logout').  More "
                             "reliable than the 200/302+cookie heuristic")
    g_auth.add_argument("--login-failure-marker", default=None,
                        help="Substring expected on a failed form login "
                             "(e.g. 'Invalid credentials')")
    # -- non-form auth (Phase 45: these call SessionManager methods that
    # already existed but had no CLI entry point)
    g_auth.add_argument("--login-basic", default=None, metavar="USER:PASS",
                        help="HTTP Basic authentication")
    g_auth.add_argument("--login-header", default=None,
                        metavar="'NAME: VALUE'",
                        help="Static auth header, e.g. 'X-API-Key: abc123' "
                             "or 'Authorization: Bearer eyJ...'")
    g_auth.add_argument("--login-json", dest="login_json",
                        action="store_true",
                        help="POST --login-user/--login-pass as a JSON "
                             "document and read the token from the response "
                             "(Juice Shop: POST /rest/user/login -> "
                             "authentication.token). The token is applied as "
                             "'Authorization: Bearer' and, on --stored-relogin,"
                             " re-seeded into the browser's localStorage.")
    g_auth.add_argument("--login-token-path", dest="login_token_path",
                        default="authentication.token",
                        help="Dotted path to the token inside the JSON login "
                             "response (default authentication.token).")
    g_auth.add_argument("--stored-relogin", dest="stored_relogin",
                        action="store_true",
                        help="Re-run the configured login AFTER each stored "
                             "injection and before the browser renders the "
                             "view. For views that serve a value snapshotted "
                             "into the session at login time (Juice Shop's "
                             "last-login IP lives in the JWT). Requires "
                             "--login-json with --login-url/--login-user.")
    g_auth.add_argument("--login-token", default=None, metavar="TOKEN",
                        help="Bearer/API token sent as "
                             "'Authorization: Bearer <token>'")
    g_auth.add_argument("--login-token-header", default="Authorization",
                        help="Header name for --login-token (default "
                             "Authorization; use X-API-Key etc.)")
    g_auth.add_argument("--login-token-scheme", default="Bearer",
                        help="Scheme prefix for --login-token; use '' for a "
                             "raw header value")
    g_auth.add_argument("--browser-local-storage", action="append",
                        default=None, metavar="KEY=VALUE",
                        help="Seed the DOM engine's browser localStorage "
                             "with this entry (repeatable). SPAs commonly "
                             "keep the session token there for their ROUTE "
                             "guards even when API calls authenticate via "
                             "cookie/header -- without it the DOM layer "
                             "renders the logged-out route shell.")
    g_auth.add_argument("--login-verify-url", default=None,
                        help="URL to GET to verify a token is accepted")
    g_auth.add_argument("--login-verify-marker", default=None,
                        help="Substring expected in the --login-verify-url "
                             "response (e.g. 'user_id')")
    g_auth.add_argument("--login-oauth-token", default=None, metavar="TOKEN",
                        help="OAuth 2.0 access token (with refresh support "
                             "when --oauth-refresh/--oauth-token-url/"
                             "--oauth-client-id are also given)")
    g_auth.add_argument("--oauth-refresh", default=None, metavar="TOKEN",
                        help="OAuth 2.0 refresh token (RFC 6749 §6)")
    g_auth.add_argument("--oauth-token-url", default=None,
                        help="OAuth token endpoint for refresh")
    g_auth.add_argument("--oauth-client-id", default=None,
                        help="OAuth client_id for refresh")
    g_auth.add_argument("--oauth-client-secret", default=None,
                        help="OAuth client_secret for refresh")
    g_auth.add_argument("--auth-refresh-interval", type=float, default=1800.0,
                        help="Re-authenticate when the session is older "
                             "than this many seconds (default 1800)")
    g_auth.add_argument("--auth-relogin-on-loss", action="store_true",
                        help="Detect 401/403/redirect-to-login during the "
                             "scan and re-authenticate automatically")
    g_auth.add_argument("--session-check", default=None, metavar="REGEX",
                        help="Response-BODY regex that means the session "
                             "died (Phase 194, dalfox --session-check "
                             "parity): a 200 page saying 'please log in' "
                             "defeats every status-based check.  Requires "
                             "an auth configuration (--login-* / --cookie).")
    g_auth.add_argument("--on-session-loss", default="relogin",
                        choices=["relogin", "abort"],
                        help="What to do when --session-check / status "
                             "checks detect a dead session (Phase 194): "
                             "'relogin' re-authenticates and retries once "
                             "(default); 'abort' stops the scan with an "
                             "honest reason -- findings so far are kept.")


def _add_cfg_args(ap):
    """Register the arguments of one argparse group."""
    # Config / Resume / Progress
    g_cfg = ap.add_argument_group("Config & Resume")
    g_cfg.add_argument("--config", default=None,
                       help="Load scan options from JSON config file")
    g_cfg.add_argument("--save-config", default=None,
                       help="Save current options to a JSON config file and exit")
    g_cfg.add_argument("--exit-code", type=int, default=0,
                       help="Exit with non-zero code if findings >= this threshold "
                            "(default: 0 = always exit 0). Set to 1 for CI gate.")
    g_cfg.add_argument("--resume", default=None,
                       help="Resume from a checkpoint file")
    g_cfg.add_argument("--checkpoint", default=None,
                       help="Save scan progress to this checkpoint file")
    g_cfg.add_argument("--progress", choices=["bar", "line", "none"],
                       default="bar", help="Progress display mode")


def _add_out_args(ap):
    """Register the arguments of one argparse group."""
    # Output
    g_out = ap.add_argument_group("Output")
    # default=None on purpose: mutually exclusive modes (scan / --passive /
    # --verify-fix / --diff) each fall back to their OWN default filename,
    # so `args.output or "mode_default.html"` is not dead code.
    g_out.add_argument("-o", "--output", default=None,
                       help="Report path (or directory for --batch)")
    g_out.add_argument("-f", "--format", default="html",
                       choices=["html", "json", "csv", "sarif", "junit",
                                "markdown", "burp", "nuclei"])
    # Phase 139: reproducible-PoC artifacts.  Off unless asked -- a scan must
    # not litter the filesystem by default, and PoCs are live attack strings.
    g_out.add_argument(
        "--poc-dir", dest="poc_dir", default=None,
        help="Write a runnable PoC per finding into this directory "
             "(<host>/<stem>.html + <stem>.sh + INDEX.md -- one "
             "subdirectory per scanned host so multi-target runs do not "
             "overwrite each other). The PoCs are live attack strings: "
             "only use on systems you are authorized to test.")
    # Phase 360: before --version existed, `--ver` was --verbose's only
    # abbreviation.  Adding --version makes that shared prefix ambiguous,
    # a silent compatibility regression for scripts using the short form.
    # Make it a third EXACT option string on the SAME action: argparse
    # resolves exact matches without abbreviation ambiguity, and a separate
    # hidden action sharing this dest would shadow the real one in
    # test_cli_subcommands' dest->action visibility map.
    g_out.add_argument("-v", "--verbose", "--ver", action="store_true")
    g_out.add_argument("--log-level", default=None,
                       choices=["debug", "info", "warning", "error"],
                       help="Logging verbosity (default: warning; "
                            "verbose implies info)")


def _add_ai_args(ap):
    """Register the arguments of one argparse group."""
    # Phase 176: LLM-written narrative report section.  Opt-in on purpose --
    # scanning is deterministic and must not depend on (or leak targets to) a
    # third-party model unless the operator asks for it.
    g_ai = ap.add_argument_group("AI report (Phase 176)")
    g_ai.add_argument(
        "--ai-report", dest="ai_report", action="store_true",
        help="Add an LLM-written analysis section (executive summary, risk "
             "rating, per-finding cause/remediation, fix priority) to the "
             "report. Findings, severities, URLs and payloads still come "
             "from the deterministic engine -- the model only writes prose. "
             "If every provider is rate-limited or unreachable, the section "
             "falls back to the built-in advice corpus, so a report is always "
             "produced. NOTE: the target URL, parameters and payloads are "
             "sent to a third-party provider when this is enabled.")
    g_ai.add_argument("--ai-config", dest="ai_config", default=None,
                      metavar="JSON",
                      help="LLM provider pool config (default: the shipped "
                           "xssentinel/data/llm_providers.json, or "
                           "XSSENTINEL_LLM_CONFIG)")
    g_ai.add_argument("--ai-lang", dest="ai_lang", default="zh",
                      choices=["zh", "en"], help="Report language (default: zh)")
    g_ai.add_argument("--ai-model", dest="ai_model", default=None,
                      metavar="NAME[,NAME]",
                      help="Only use these models from the pool (failover "
                           "still applies across them)")
    g_ai.add_argument("--ai-max-findings", dest="ai_max_findings", type=int,
                      default=25, metavar="N",
                      help="Cap how many findings go into the prompt; the "
                           "rest are summarised as a count (default: 25)")
    g_ai.add_argument("--ai-timeout", dest="ai_timeout", type=float,
                      default=None, metavar="SEC",
                      help="Per-call read timeout (default: pool config, 60s)")
    g_ai.add_argument("--ai-check", dest="ai_check", action="store_true",
                      help="Probe every provider in the pool with one tiny "
                           "call, print a health table, and exit (no scan). "
                           "Costs one minimal request per candidate.")
    g_ai.add_argument("--ai-reset", dest="ai_reset", action="store_true",
                      help="Clear all stored cooldowns for the pool and exit.")


def _add_passive_args(ap):
    """Register the arguments of one argparse group."""
    # Phase 44: passive proxy scanning (learned from xray / w13scan).
    g_passive = ap.add_argument_group("Passive proxy (Phase 44)")
    g_passive.add_argument("--passive", action="store_true",
                           help="Run as a passive HTTP proxy: capture "
                                "browser traffic, extract params, scan each "
                                "unique endpoint (xray/w13scan-style)")
    g_passive.add_argument("--proxy-port", dest="proxy_port", type=int,
                           default=8080,
                           help="Port for the passive proxy (default: 8080)")
    g_passive.add_argument("--proxy-host", dest="proxy_host",
                           default="127.0.0.1",
                           help="Bind address for the passive proxy "
                                "(default: 127.0.0.1)")
    # Phase 50: HTTPS interception (the documented --passive-mitm extension).
    g_passive.add_argument("--mitm-ca", dest="mitm_ca", default=None,
                           metavar="PEM",
                           help="Enable HTTPS interception: combined CA "
                                "key+cert PEM path (auto-generated when "
                                "missing).  Install the sibling "
                                "<path>-cert.pem into the browser/OS trust "
                                "store so intercepted per-host certs are "
                                "accepted; out-of-scope hosts stay blind "
                                "tunneled.")


def _add_grep_args(ap):
    """Register the arguments of one argparse group."""
    # Phase 44: fast SQLi error-reflection grep (learned from dalfox/xray).
    g_grep = ap.add_argument_group("Fast checks (Phase 44)")
    g_grep.add_argument("--sqli-check", action="store_true",
                        help="Fast SQLi error-reflection grep: inject quote "
                             "probes, match DB error fingerprints "
                             "(dalfox grep-engine style)")
    g_grep.add_argument("--check-outdated-js", action="store_true",
                        help="Report outdated JS libraries (known-CVE "
                             "versions) found in page HTML (XSStrike "
                             "retireJS style)")


def _ai_model_filter(args) -> list | None:
    """Parse ``--ai-model a,b`` into a list, or None for "no filter"."""
    raw = getattr(args, "ai_model", None)
    if not raw:
        return None
    names = [m.strip() for m in str(raw).split(",") if m.strip()]
    return names or None


def _load_ai_pool(args):
    """Build the pool from CLI options.  Returns ``(pool, error)``.

    A pool that cannot be loaded is a warning, never a fatal error: the scan
    itself does not need a model, and the report degrades to the template.
    """
    from .core.llm_pool import LLMPool
    try:
        return LLMPool.from_file(getattr(args, "ai_config", None)), None
    except Exception as e:
        return None, f"{type(e).__name__}: {e}"


def _run_ai_check(args) -> int:
    """``--ai-check``: probe every candidate once and print a health table.

    Deliberately ignores cooldowns -- this answers "which of my keys still
    work?", which is a different question from "who should I route to now?".
    """
    pool, err = _load_ai_pool(args)
    if pool is None:
        print(f"[!] Cannot load LLM pool: {err}", file=human())
        print("[*] Put a pool at xssentinel/data/llm_providers.json, or pass "
              "--ai-config, or set XSSENTINEL_LLM_CONFIG.", file=human())
        return 1

    models = _ai_model_filter(args)
    pool_cands = [c for c in pool.candidates if pool._matches(c, models)]
    print(f"[*] Pool   : {pool.source}", file=human())
    print(f"[*] State  : {pool.state_path}", file=human())
    print(f"[*] Probes : {len(pool_cands)} candidate(s), 1 minimal call each", file=human())
    if models:
        print(f"[*] Filter : models={models}", file=human())
    print(file=human())

    # --ai-timeout used to be declared but never reached --ai-check: the
    # command probed every provider with the pool's (unbounded) default.
    rows = pool.probe(models=models,
                      timeout=getattr(args, "ai_timeout", None))
    print(f"{'result':<12} {'provider':<12} {'model':<30} {'key':<18} {'s':>6}", file=human())
    print("-" * 84, file=human())
    for r in rows:
        tag = "OK" if r["ok"] else (r["kind"] or "fail")
        if not r["ok"] and r.get("status"):
            tag = f"{tag}/{r['status']}"
        print(f"{tag:<12} {r['provider']:<12} {r['model'][:30]:<30} "
              f"{r['key']:<18} {r['elapsed']:>5.1f}", file=human())
        if not r["ok"] and r.get("detail"):
            print(f"{'':<12} └─ {str(r['detail'])[:150]}", file=human())
        elif r["ok"] and r.get("reply"):
            print(f"{'':<12} └─ {r['reply'][:80]}", file=human())
    ok = sum(1 for r in rows if r["ok"])
    print(file=human())
    print(f"[+] {ok}/{len(rows)} candidate(s) answered.", file=human())
    if ok == 0:
        print("[!] No provider is usable right now -- --ai-report would fall "
              "back to the deterministic template.", file=human())
    return 0 if ok else 2


def _run_ai_reset(args) -> int:
    """``--ai-reset``: drop every stored cooldown for the pool."""
    pool, err = _load_ai_pool(args)
    if pool is None:
        print(f"[!] Cannot load LLM pool: {err}", file=human())
        return 1
    before = [c.describe() for c in pool.cooling()]
    pool.reset_state()
    print(f"[+] Cooldown state cleared: {pool.state_path}", file=human())
    if before:
        print(f"[*] Was cooling: {', '.join(before)}", file=human())
    return 0


def _build_spec_targets(args, urls):
    """Phase 211: turn the operator's input surface into scan targets.

    HAR / OpenAPI produce SPEC targets (per-URL method, body, cookies,
    headers -- used as per-target overrides later); sitemap / wayback
    produce a plain URL list; GraphQL produces both a mining wordlist
    (args.gql_params) and JSON-carrier mutation targets.

    Returns a dict with ``spec_targets``, ``src_label``, ``urls`` and
    ``err``.  ``err`` is the exit code (2) when an import failed and the
    caller must return immediately, else None.  A dict rather than a
    tuple because the block grew four out-values and positional returns
    were how the original `return 2` got lost.
    """
    spec_targets: list = []
    src_label = None

    if getattr(args, "har", None):
        from .core.har_import import har_to_scan_targets
        try:
            spec_targets = har_to_scan_targets(args.har)
        except Exception as e:
            _log.error("HAR import failed: %s", e)
            return {"spec_targets": spec_targets, "src_label": src_label, "urls": urls, "err": 2}
        src_label = f"HAR {args.har}"
    elif getattr(args, "openapi", None):
        from .core.openapi_import import openapi_to_scan_targets
        try:
            spec_targets = openapi_to_scan_targets(args.openapi)
        except Exception as e:
            _log.error("OpenAPI import failed: %s", e)
            return {"spec_targets": spec_targets, "src_label": src_label, "urls": urls, "err": 2}
        src_label = f"OpenAPI {args.openapi}"
    elif getattr(args, "sitemap", None):
        from .core.sitemap_import import sitemap_to_urls
        try:
            urls = sitemap_to_urls(args.sitemap, timeout=args.timeout)
        except Exception as e:
            _log.error("Sitemap import failed: %s", e)
            return {"spec_targets": spec_targets, "src_label": src_label, "urls": urls, "err": 2}
        if not urls:
            _log.error("Sitemap %s expanded to zero URLs.", args.sitemap)
            return {"spec_targets": spec_targets, "src_label": src_label, "urls": urls, "err": 2}
        # Phase 176l parity: <loc> hosts the operator did not name are not
        # authorizations.  Reuse the HAR/OpenAPI partition so --allow-host /
        # --allow-any-host behave identically across imports.
        from .core import scoping as _scoping
        patterns = _scoping.baseline_hosts([args.sitemap],
                                           getattr(args, "allow_host", []))
        if not getattr(args, "allow_any_host", False):
            wrapped, dropped = _scoping.partition_by_scope(
                [{"url": u} for u in urls], patterns)
            if dropped:
                hosts = sorted({d.get("host") or "?" for d in dropped})
                print("\n[!] %d sitemap URL(s) are OUTSIDE the sitemap's "
                      "host and were not imported. Hosts: " % len(dropped)
                      + ", ".join(hosts[:12]), file=sys.stderr)
            urls = [t["url"] for t in wrapped]
            if not urls:
                _log.error("Every sitemap URL was out of scope; nothing to"
                           " scan. Re-run with --allow-host.")
                return {"spec_targets": spec_targets, "src_label": src_label, "urls": urls, "err": 2}
        print(f"[*] Sitemap {args.sitemap}: {len(urls)} URL(s) imported", file=human())
    elif getattr(args, "wayback", None):
        from .core.wayback_import import wayback_to_urls, normalize_target
        try:
            urls = wayback_to_urls(args.wayback, timeout=max(args.timeout, 30))
        except Exception as e:
            _log.error("Wayback import failed: %s", e)
            return {"spec_targets": spec_targets, "src_label": src_label, "urls": urls, "err": 2}
        if not urls:
            _log.error("Wayback %s expanded to zero URLs.", args.wayback)
            return {"spec_targets": spec_targets, "src_label": src_label, "urls": urls, "err": 2}
        # The archive covers the whole web; the operator named ONE host.
        # Same partition as the sitemap import -- --allow-host /
        # --allow-any-host behave identically across all imports.
        from .core import scoping as _scoping
        patterns = _scoping.baseline_hosts([normalize_target(args.wayback)],
                                           getattr(args, "allow_host", []))
        if not getattr(args, "allow_any_host", False):
            wrapped, dropped = _scoping.partition_by_scope(
                [{"url": u} for u in urls], patterns)
            if dropped:
                hosts = sorted({d.get("host") or "?" for d in dropped})
                print("\n[!] %d wayback URL(s) are OUTSIDE the named host"
                      " and were not imported. Hosts: " % len(dropped)
                      + ", ".join(hosts[:12]), file=sys.stderr)
            urls = [t["url"] for t in wrapped]
            if not urls:
                _log.error("Every wayback URL was out of scope; nothing to"
                           " scan. Re-run with --allow-host.")
                return {"spec_targets": spec_targets, "src_label": src_label, "urls": urls, "err": 2}
        print(f"[*] Wayback {args.wayback}: {len(urls)} URL(s) imported", file=human())
    elif getattr(args, "gql", None):
        from .core.gql_import import gql_param_candidates,             gql_mutation_targets
        try:
            gql_names = gql_param_candidates(args.gql,
                                             timeout=max(args.timeout, 15))
        except Exception as e:
            _log.error("GraphQL introspection failed: %s", e)
            return {"spec_targets": spec_targets, "src_label": src_label, "urls": urls, "err": 2}
        if not gql_names:
            _log.error("GraphQL %s exposed zero usable parameter names.",
                       args.gql)
            return {"spec_targets": spec_targets, "src_label": src_label, "urls": urls, "err": 2}
        # The names ride args into the scan setup, where they merge into
        # the param-mining wordlist; the endpoint itself is the target.
        args.gql_params = gql_names
        # Phase 204: one JSON-carrier target per string-arg mutation --
        # the variables object is a plain JSON document, so the scanner's
        # existing leaf probing (json_leaf_paths / _set_json_leaf) injects
        # the full payload ladder into every String/ID argument.  The
        # first spec reproduces the plain-GET mining pass.
        try:
            mutation_specs = gql_mutation_targets(
                args.gql, timeout=max(args.timeout, 15))
        except Exception as e:
            _log.warning("GraphQL mutation targets failed (continuing "
                         "with the mining pass): %s", e)
            mutation_specs = []
        spec_targets = [
            {"url": args.gql, "method": "GET", "data": "",
             "cookies": [], "headers": []}
        ] + mutation_specs
        urls = [t["url"] for t in spec_targets]
        print(f"[*] GraphQL {args.gql}: {len(gql_names)} parameter name(s) "
              f"into the mining wordlist + {len(mutation_specs)} mutation "
              f"target(s) (JSON-carrier probing)", file=human())

    return {"spec_targets": spec_targets, "src_label": src_label,
            "urls": urls, "err": None}


def main(argv=None):
    """CLI entry -- the Phase 323 terminal-sink guard is scoped to the call.

    Console lines carry target-derived data (reflected strings, discovered
    URLs/params, server error text), so a hostile response with ANSI/VT
    escape sequences must not be able to rewrite the operator's terminal
    (see :mod:`xssentinel.core.term_safe`).  The guard is installed for
    the duration of the run and removed on the way out, so an in-process
    test driver never leaks a patched ``print`` into the host process.
    ``--mcp`` uninstalls it before serving: stdout there is a JSON-RPC
    protocol channel whose payload bytes must stay exact (the MCP server
    already forbids any print to stdout).

    Phase 360: a closed downstream pipe is a normal end of output, not a
    crash.  Before, ``-o - | head -1`` made every remaining batch target
    look like a failed scan (exit 3) and left an ``Exception ignored on
    flushing sys.stdout`` traceback at interpreter shutdown.
    """
    from .core.term_safe import (install_cli_print_guard,
                                  uninstall_cli_print_guard)
    install_cli_print_guard()
    try:
        return _main_impl(argv)
    except OutputPipeClosed:
        print("[!] stdout consumer closed (broken pipe); stopping output.",
              file=sys.stderr)
        _silence_stdout()
        return 0
    finally:
        reset_human_stream()
        uninstall_cli_print_guard()


def _silence_stdout() -> None:
    """Keep the interpreter's final flush from re-raising on a dead pipe."""
    try:
        sys.stdout.flush()
    except (OSError, ValueError):
        pass
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        os.close(devnull)
    except (OSError, ValueError, AttributeError):
        pass


def _split_subcommand(argv):
    """Map a leading mode name onto the flag it stands for.

    Returns ``(mode, argv)``.  The subcommand never reaches argparse: it is
    replaced by the flag that already selects that mode, so there is exactly
    one code path per mode and no second definition of what `serve` means.

    A first argument that is not a known mode is left alone -- that is how
    `xssentinel -u X` and `xssentinel --serve` keep working unchanged.

    Phase 422: a mode whose flag takes a VALUE must not have a following
    help token swallowed as that value.  `audit-app --help` used to parse
    as `--audit-app "--help"` and die with "expected one argument" instead
    of printing the mode's help.  When the mode's flag is value-taking and
    the next token is a help request, the mode name is dropped so argparse
    sees a bare `--help` and `build_parser` still receives the mode.
    """
    if not argv:
        return "scan", argv
    extra = _SUBCOMMANDS.get(argv[0])
    if extra is None:
        return "scan", argv
    mode = argv[0]
    rest = argv[1:]
    if (extra and rest and rest[0] in ("-h", "--help")
            and mode in _VALUE_TAKING_MODES):
        return mode, rest
    return mode, [*extra, *rest]


def _note_env_proxy(urls: list, args) -> None:
    """Say so when the environment proxy stands between the scan and target.

    Phase 347.  ``requests`` honours ``HTTP(S)_PROXY`` by design, so this is
    not a behaviour change -- it is the missing sentence in the report of what
    happened.  A relay that answers every request with its own page produces
    "completed, 0 findings": the scan is correct about the traffic it sent
    and wrong about what the reader will conclude.  Explicit ``-x`` /
    ``--proxy-list`` are silent here: the operator named that egress.
    """
    if getattr(args, "proxy", None) or getattr(args, "proxy_list", None):
        return
    proxy = None
    for url in urls[:5]:
        proxy = env_proxy_for(url)
        if proxy:
            break
    if not proxy:
        return
    more = f" (and {len(urls) - 1} more target(s))" if len(urls) > 1 else ""
    print(f"[*] Environment proxy in effect: {proxy}{more}. Requests honour "
          "HTTP(S)_PROXY, so a proxy that answers for the target makes "
          "'0 findings' a statement about the proxy. Set NO_PROXY or unset "
          "the variable to scan the target directly.", file=sys.stderr)


def _print_failure_reasons(reasons: dict, limit: int = 3) -> None:
    """Name the causes behind an incomplete run (Phase 347).

    The count without the cause is the shape this project keeps finding and
    fixing elsewhere: "5 of 5 received no response" is a verdict, but the
    operator cannot tell a dead host from a proxy that ate the traffic from
    a TLS handshake that never completed.  Printed on stderr next to the
    verdict, and carried into the JSON report by the same tally.
    """
    if not reasons:
        return
    ordered = sorted(reasons.items(), key=lambda kv: -kv[1]["count"])[:limit]
    print("[!] Why: " + "; ".join(f"{label} x{v['count']}"
                                  for label, v in ordered), file=sys.stderr)
    for label, v in ordered:
        if v.get("example"):
            print(f"    - {label}: {v['example']}", file=sys.stderr)


def _bind_human_stream(args) -> bool:
    """Bind ``human()`` for this invocation; return whether stdout is a channel.

    Phase 360: called once after ``parse_args`` and AGAIN after the config
    merge, because ``--config`` may itself set ``"output": "-"``.  Without
    the second call a config-driven stdout report worked but every human
    line still polluted it -- the same decision was being made from two
    half-correct places.
    """
    stdout_output = getattr(args, "output", None) == "-"
    set_human_stream(sys.stderr if stdout_output else sys.stdout)
    return stdout_output


def _explicit_cli_values(mode: str, argv: list) -> dict:
    """Return ONLY the options the operator typed, not argparse defaults.

    Phase 360: ``vars(ap.parse_args(argv))`` carries every default
    (``format='html'``, ``timeout=15``, ``method='GET'``, ``output='report.html'``...).
    Passing that to ``Config.merge_args`` made ``--config`` silently lose
    every key whose CLI has a non-empty default -- measured:
    ``{"format": "json", "timeout": 42, "output": "-"}`` produced an HTML
    report into ``report.html`` with ``timeout=15``.  A second parser whose
    defaults are all ``None`` distinguishes "typed ``--timeout 15``" from
    "did not type it" without a hand-maintained list of defaults (that list
    is exactly the kind of duplicated contract this project keeps catching).
    """
    shadow = build_parser(mode)
    for action in shadow._actions:
        action.default = None
    return {k: v for k, v in vars(shadow.parse_args(argv)).items()
            if v is not None}


_MODE_NOT_HANDLED = object()


def _dispatch_cli_modes(args):
    """Run every CLI mode that terminates before target handling.

    Returns the mode's exit code, or ``_MODE_NOT_HANDLED`` when the caller
    must continue into the normal scan pipeline.  ``--raw-request`` and the
    default ``-o`` name fall through by mutating ``args`` in place and
    reaching the sentinel return.
    """
    # --self-test: run the built-in self-test suite and exit.
    if args.self_test:
        return _run_self_test()

    # Phase 422: --audit-app audits a local application package.  Sits with
    # the other no-target modes: it needs no URL, so it must be handled
    # before target parsing tries to make sense of argv.
    if getattr(args, "audit_app", None):
        from .cli_audit_app import run_audit_app
        return run_audit_app(args)

    # Phase 176: LLM pool diagnostics -- no scan, no target needed.
    if getattr(args, "ai_check", False):
        return _run_ai_check(args)
    if getattr(args, "ai_reset", False):
        return _run_ai_reset(args)

    # --serve: start the REST API server (microservice mode).
    if args.serve:
        return _run_serve(args)

    # Phase 189: MCP stdio server (dalfox v3 parity) -- agents drive the
    # scanner as a tool over JSON-RPC/stdio.  Must sit before target
    # handling: MCP mode carries its targets in tool calls, not argv.
    # Phase 323: uninstall the terminal print guard first -- stdout is
    # the protocol channel here and its payload bytes must stay exact.
    if getattr(args, "mcp", False):
        from .core.term_safe import uninstall_cli_print_guard
        uninstall_cli_print_guard()
        from .api.mcp_server import serve as _mcp_serve
        # Phase 383: the operator's --allow-host / --allow-any-host values
        # pin the MCP authorization scope at server start; with neither, the
        # first-use-pinning default applies.
        return _mcp_serve(
            allow_hosts=getattr(args, "allow_host", None),
            allow_any_host=bool(getattr(args, "allow_any_host", False)))

    # Phase 80: --fuzz-body marker injection mode.
    if getattr(args, "fuzz_body", None):
        return _run_marker_fuzz(args)

    # Phase 169: --sandbox offline payload trial (no target, no browser).
    if getattr(args, "sandbox", None) or getattr(args, "sandbox_hosts", False) \
            or getattr(args, "sandbox_response", None):
        return _run_sandbox(args)

    # Phase 44: --passive -- run as a passive proxy scanner (xray-style).
    if getattr(args, "passive", False):
        return _run_passive_proxy(args)

    # Phase 83: --raw-request -- parse the raw file into args and fall
    # through to the normal scan pipeline (auth/OOB/checkpoint included).
    if getattr(args, "raw_request", None):
        # Phase 360 follow-up: a malformed raw request used to escape as an
        # uncaught RawRequestError (rc=1 + traceback).  Treat this input
        # surface like --config / --batch: shared decoder + honest rc=2.
        from .core.http_raw import RawRequestError, parse_raw_request
        raw_text, raw_err = read_text_file(args.raw_request)
        if raw_err:
            print(f"[!] {raw_err}", file=sys.stderr)
            return 2
        try:
            parsed = parse_raw_request(raw_text)
        except RawRequestError as e:
            print(f"[!] Invalid raw HTTP request in {args.raw_request}: {e}",
                  file=sys.stderr)
            return 2
        args.url = parsed["url"]
        args.method = parsed["method"]
        if parsed["cookies"] and not args.cookie:
            args.cookie = parsed["cookies"]
        if parsed["body"] and not args.data:
            args.data = parsed["body"]
        for hname, hval in parsed["headers"].items():
            if hname.lower() in ("host", "content-length", "cookie",
                                 "content-type", "connection"):
                continue
            if hname.lower() == "user-agent" and not args.user_agent:
                args.user_agent = hval
                continue
            args.header.append(f"{hname}: {hval}")
        print(f"[*] raw request loaded: {args.method} {args.url} "
              f"({len(parsed['headers'])} headers)", file=human())

    # --verify-fix: replay findings from a previous JSON report.
    if args.verify_fix:
        return _run_verify_fix(args)

    # --diff: compare two JSON reports and emit a diff report.
    if args.diff:
        return _run_diff(args)

    # Scan-mode default output (modes above fall back to their own names).
    # Phase 49: nuclei produces a template DIRECTORY and burp an XML file,
    # so those formats get honest default names instead of report.html +
    # appended extension.
    if args.output is None:
        if args.format == "nuclei":
            args.output = "xssentinel-nuclei"
        elif args.format == "burp":
            args.output = "xssentinel-burp.xml"
        else:
            args.output = "report.html"
    return _MODE_NOT_HANDLED

def _main_impl(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    mode, argv = _split_subcommand(list(argv))
    ap = build_parser(mode)
    args = ap.parse_args(argv)

    # Phase 359: ``-o -`` makes stdout a MACHINE channel (one report frame
    # per target).  Phase 360: the stream lives in cli_output.human(), so
    # cli_runner / cli_commands prints obey the same contract -- measured
    # stdout pollution on login / ai-report / fuzz / discover / spec import.
    # Scoped to the call, not a sys.stdout patch: main() resets it in finally.
    stdout_output = _bind_human_stream(args)

    # Configure logging based on --log-level or --verbose.
    level = args.log_level
    if level is None:
        # Phase 37 (P0-3): verbose now routes through the logger at DEBUG;
        # core modules' verbose diagnostics are _log.debug() calls.
        level = "debug" if args.verbose else "warning"
    configure_logging(level)

    # Phase 347: the process temp dir must be writable before anything calls
    # tempfile.  When it is not, Python silently falls back to the current
    # working directory and the scan leaves 0-byte tmp* files wherever the
    # operator happens to be standing (measured: two per run on a
    # Low-integrity Windows tree).  Reported rather than done silently --
    # moving a user's temp files is a fact about the run, not an internal
    # detail.
    _temp_moved = ensure_writable_temp()
    if _temp_moved:
        print(f"[*] System temp dir not writable; using {_temp_moved}",
              file=sys.stderr)

    _mode_rc = _dispatch_cli_modes(args)
    if _mode_rc is not _MODE_NOT_HANDLED:
        return _mode_rc


    # Load config file and merge with CLI args.  Phase 360: a bad config is
    # an honest usage error (rc=2), never an empty Config that silently
    # discards the operator's target and then blames them for "no target".
    try:
        cfg = Config.load(args.config) if args.config else Config()
    except ConfigError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 2
    cli_dict = _explicit_cli_values(mode, argv)
    merged = cfg.merge_args(cli_dict)

    # Apply merged config to args (CLI already took precedence in merge_args).
    for k, v in merged.items():
        if k not in ("login", "batch_file", "custom_payloads", "verify_ssl"):
            setattr(args, k, v)
    args.verify_ssl = not args.no_verify_ssl

    # The config may have chosen the stdout channel itself (``"output": "-"``).
    # Re-bind the human stream AFTER the merge so both paths honour the same
    # contract; the format gate below then covers config-driven values too.
    stdout_output = _bind_human_stream(args)

    # --save-config: dump current options and exit.
    if args.save_config:
        cfg_data = {k: v for k, v in vars(args).items()
                    if v is not None and v != "" and v is not False
                    and k not in ("save_config", "config", "resume",
                                  "checkpoint", "batch",
                                  "login_pass", "login_basic",
                                  "login_token", "login_oauth_token",
                                  "oauth_client_secret", "webhook_secret")}
        omitted = [k for k in ("login_pass", "login_basic", "login_token",
                               "login_oauth_token", "oauth_client_secret",
                               "webhook_secret")
                   if getattr(args, k, None)]
        if omitted:
            print("[!] --save-config: secret values omitted from the "
                  "config file (re-enter on use): " + ", ".join(omitted),
                  file=sys.stderr)

        if save_config(args.save_config, cfg_data):
            print(f"[+] Config saved to {args.save_config}", file=human())
            return 0
        _log.error("Failed to save config to %s", args.save_config)
        return 1

    # Determine target URL(s).  Phase 88: --batch-stdin accepts URLs on
    # stdin so recon pipelines can stream straight into the scanner
    # (``httpx ... | xssentinel --batch-stdin -o out/``).  Target loading
    # (file/stdin/comment stripping/duplicate suppression) lives in
    # cli_runner.load_target_urls so tests can drive it directly.
    from .cli_runner import load_target_urls
    urls, load_err = load_target_urls(
        batch_file=args.batch, batch_stdin=args.batch_stdin,
        url=args.url)
    if load_err:
        _log.error("%s", load_err)
        return 2

    # The operator-named targets are the authorization record.  Captured here
    # because an import below replaces `urls` wholesale with spec-derived
    # endpoints, after which "which hosts did the human actually type" would be
    # unanswerable -- and that question is what scopes a probe.
    operator_urls = list(urls)

    # Phase 88/89 (P1): --har / --openapi expand into one scan target per
    # captured/declared HTTP operation (method/body/cookies/headers or
    # security preserved).  Spec targets override the global
    # method/data/cookie per URL, so they are kept separate from the
    # plain-URL list.
    spec_targets: list[dict] = []
    # Phase 211: the import surface (HAR / OpenAPI / sitemap / wayback /
    # GraphQL) moved to _build_spec_targets.  err is an exit code the caller
    # must return as-is.
    built = _build_spec_targets(args, urls)
    if built["err"]:
        return built["err"]
    spec_targets = built["spec_targets"]
    src_label = built["src_label"]
    urls = built["urls"]

    if spec_targets:
        urls = [t["url"] for t in spec_targets]
        print(f"[*] {src_label}: {len(spec_targets)} endpoint(s) imported",
              file=human())

    if not urls:
        # Phase 359: a usage error is not a report.  Printing the full 40 KB
        # --help on stdout polluted pipelines that expected machine-readable
        # output (and put the actual error on a different stream).  Keep
        # stdout empty, say the short version on stderr, same exit code.
        print("[!] No target specified. Use -u URL, --batch FILE, "
              "--batch-stdin, --har FILE, --openapi FILE, --sitemap, "
              "--wayback or --gql. See --help for all options.",
              file=sys.stderr)
        return 2

    # Validate URLs.
    for url in urls:
        parsed = urlparse(url)
        if not parsed.scheme or not parsed.netloc:
            _log.error("Invalid URL: %s", url)
            return 2

    # Phase 347: an environment proxy rewrites what the scan is actually
    # talking to.  Measured: with HTTP_PROXY set by the host environment, a
    # scan of 127.0.0.1 returned "0 findings, completed" because every
    # request went to the proxy -- a clean-looking result that described the
    # relay, not the target.  Not a behaviour change (requests honours the
    # environment by design); it is the same rule as the exit-code gate:
    # the run must say what it did, so nobody reads a proxy's answer as the
    # target's.
    _note_env_proxy(urls, args)

    # Phase 176l: an imported host is not an authorized host.  A browser HAR
    # carries the site's CDN / analytics / SSO domains next to the application,
    # and probing those is contacting a third party.  The check is host-exact on
    # purpose -- `api.example.com` and `cdn.example.com` can be different
    # authorizations, and the operator is the one who knows that.
    scope_dropped: list[dict] = []
    if spec_targets:
        from .core import scoping
        patterns = scoping.baseline_hosts(operator_urls,
                                          getattr(args, "allow_host", []))
        if args.allow_any_host:
            print("[!] --allow-any-host: probing every host the import names,"
                  " third parties included: "
                  + ", ".join(scoping.distinct_hosts(spec_targets)[:12]),
                  file=sys.stderr)
        elif patterns:
            spec_targets, scope_dropped = scoping.partition_by_scope(
                spec_targets, patterns)
            if scope_dropped:
                hosts = sorted({d.get("host") or "?" for d in scope_dropped})
                print(f"\n[!] {len(scope_dropped)} imported endpoint(s) are"
                      " OUTSIDE the scan scope and were not probed."
                      " Hosts: " + ", ".join(hosts[:12])
                      + (" ..." if len(hosts) > 12 else ""), file=sys.stderr)
                print("    Name a host deliberately with --allow-host HOST"
                      " ('.example.com' for a whole domain), or pass"
                      " --allow-any-host to disable this check.",
                      file=sys.stderr)
            urls = [t["url"] for t in spec_targets]
            if not urls:
                _log.error("Every imported endpoint was out of scope; nothing to"
                           " scan. Re-run with --allow-host for the hosts above.")
                return 2
        else:
            # Import-only run (-u absent): the file the operator chose defines
            # scope, but the host set is stated before any traffic goes out.
            hosts = scoping.distinct_hosts(spec_targets)
            print(f"[*] Import defines scope: {len(hosts)} host(s) will be"
                  " probed: " + ", ".join(hosts[:12])
                  + (" ..." if len(hosts) > 12 else ""), file=human())

    # Build shared HTTP requester.
    headers = {}
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    cookies = {}
    if args.cookie:
        for part in args.cookie.split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                cookies[k.strip()] = v.strip()

    # Phase 46 wiring: --user-agent / --random-agent / --marker-prefix were
    # parsed but never consumed (dead flags).  The UA override feeds the
    # shared requester (and therefore every worker clone); the marker
    # prefix is a module-global consumed by stealth.marker() in every
    # detection layer.  An explicit -H "User-Agent: ..." wins over
    # --random-agent (last-mile override).
    #
    # Resolved BEFORE the Requester is built (Phase 51): --rotate-headers
    # binds its browser bundle to the session UA, so the persona must
    # already be in place when the rotator is created.
    try:
        from .core.stealth import pick_user_agent, set_marker_prefix
        _ua = pick_user_agent(getattr(args, "user_agent", None),
                              getattr(args, "random_agent", False))
        if _ua and "User-Agent" not in headers:
            headers["User-Agent"] = _ua
        if getattr(args, "marker_prefix", None):
            set_marker_prefix(args.marker_prefix)
    except Exception as e:                       # stealth must never break setup
        _log.debug("stealth wiring skipped: %s", e)

    # Phase 51: proxy rotation / header rotation / pacing jitter (the last
    # un-wired half of the pentest audit's stealth item).  All default OFF.
    _proxy_pool = None
    try:
        from .core.stealth import load_proxies
        _proxy_pool = load_proxies(getattr(args, "proxy_list", None)) or None
        if _proxy_pool:
            print(f"[*] Proxy rotation: {len(_proxy_pool)} proxy/proxies "
                  f"in pool", file=human())
    except Exception as e:
        _log.debug("proxy pool setup skipped: %s", e)
        _proxy_pool = None

    requester = Requester(timeout=args.timeout, proxy=args.proxy,
                          headers=headers or None, cookies=cookies or None,
                          verify_ssl=args.verify_ssl,
                          rate_limit=args.rate_limit,
                          proxy_pool=_proxy_pool,
                          max_response_bytes=getattr(
                              args, "max_response_bytes", 0),
                          rotate_headers=getattr(args, "rotate_headers",
                                                 False),
                          stop_at_cross_origin=getattr(
                              args, "stop_at_cross_origin", False),
                          jitter=getattr(args, "jitter_ratio", 0.0) or 0.0)

    # Phase 46: one shared request budget for the whole run (batch mode
    # included) -- the per-URL Scanner instances all spend against it via
    # the shared requester.
    if getattr(args, "max_requests", None) or \
            getattr(args, "max_requests_per_endpoint", None):
        from .core.budget import Budget
        requester.budget = Budget(
            max_total=getattr(args, "max_requests", None),
            max_per_endpoint=getattr(args, "max_requests_per_endpoint", None))

    # Phase 46: circuit breaker -- stop gracefully when the target starts
    # answering 5xx/429 in bulk (down / overloaded / already blocking us).
    _bth = getattr(args, "breaker_threshold", 25)
    if _bth and _bth > 0:
        from .core.budget import CircuitBreaker
        requester.breaker = CircuitBreaker(threshold=_bth, window=120.0)

    # Pre-scan login (returns a SessionManager so the scan loop can keep
    # the session alive -- Phase 45: previously the return value was
    # discarded and the session silently expired on long scans).
    session_mgr = _do_login(requester, args)

    # Phase 150: authenticated state for the real-browser DOM layer.
    # Headers: only the ones an auth method actually set.  Cookies: the
    # requester's jar as built so far -- operator --cookie entries and
    # form-login session cookies, i.e. exactly what a logged-in browser
    # would carry.  localStorage: explicit --browser-local-storage entries
    # (SPA route guards read the token there even when APIs authenticate
    # via cookie -- observed on Juice Shop: cookie alone still rendered
    # the 403 route shell).
    auth_state = ({}, [], {})
    try:
        _req_session = getattr(requester, "session", None)
        _hdrs = {}
        if session_mgr is not None:
            _hdrs, _ = session_mgr.auth_browser_state()
        _ckies = _jar_cookie_dicts(_req_session)
        # JSON-login tokens live in localStorage for SPA route guards; seed
        # them from the login response, then let explicit flags override.
        _ls = dict(getattr(session_mgr, "browser_local_storage", None) or {})
        for _kv in (getattr(args, "browser_local_storage", None) or []):
            _k, _, _v = _kv.partition("=")
            if _k.strip():
                _ls[_k.strip()] = _v
        auth_state = (_hdrs, _ckies, _ls)
    except Exception as e:
        _log.debug("auth browser state unavailable: %s", e)

    # OOB listener.
    #
    # Phase 134: the bind address and the advertised callback host are
    # separate knobs.  Passing --oob-host means "the target must be able to
    # reach this host", so bind every interface unless told otherwise --
    # binding 127.0.0.1 while advertising a public name is the classic
    # "listener is up but nothing ever arrives" setup.
    oob = None
    if args.oob:
        _oob_host = getattr(args, "oob_host", None)
        _oob_bind = getattr(args, "oob_bind", None) or (
            "0.0.0.0" if _oob_host else "127.0.0.1")
        oob = make_listener(args.oob, host=_oob_bind,
                            port=getattr(args, "oob_port", None) or 8900,
                            public_host=_oob_host)
        _warn = oob_callback_warning(oob, urls)
        if _warn:
            print(f"[!] {_warn}", file=sys.stderr)

    # Progress reporter.
    progress = _build_progress(args.progress)

    # Checkpoint (resume or new).
    checkpoint = None
    if args.resume:
        # Phase 360 follow-up: "no file yet" is a legitimate fresh start,
        # but "a file exists and cannot be read" used to be reported with
        # the same sentence -- silently discarding the operator's resume
        # progress (or, for a non-object JSON, crashing with AttributeError).
        if os.path.isfile(args.resume):
            checkpoint = Checkpoint.load(args.resume)
            if checkpoint:
                print(f"[*] Resumed from {args.resume} "
                      f"({checkpoint.scanned_count} URL(s) already scanned)",
                      file=human())
            else:
                print(f"[!] {args.resume} is not a valid XSSentinel "
                      "checkpoint (unreadable or wrong schema). Refusing to "
                      "silently discard resume state; fix or remove the file.",
                      file=sys.stderr)
                return 2
        else:
            print(f"[*] No checkpoint at {args.resume}, starting fresh",
                  file=human())
            checkpoint = Checkpoint(args.resume, urls[0] if urls else "")
    elif args.checkpoint:
        checkpoint = Checkpoint(args.checkpoint, urls[0] if urls else "")

    # Determine output path (file or directory for batch).  --batch-stdin
    # and --har behave like --batch for reporting purposes (per-target
    # files under -o DIR, or next to -o FILE when a directory is not
    # given).
    is_batch = bool(args.batch or args.batch_stdin or spec_targets)
    # Phase 360: one gate for BOTH shapes of "stdout cannot carry this
    # format".  Before, a single-target ``-o - -f nuclei`` fell through to
    # the report writer, raised ValueError, was caught as "report write
    # failed" and exited 3 ("scan incomplete") -- a usage error lying about
    # a scan that had actually succeeded.  The batch shape already returned
    # 2; now both do, BEFORE any scan work.
    if stdout_output and args.format == "nuclei":
        print("[!] -o - cannot write -f nuclei (it is a template DIRECTORY, "
              "not a single report). Use a file path or -f json.",
              file=sys.stderr)
        return 2
    if stdout_output and is_batch and args.format != "json":
        # One machine-readable frame per target.  Concatenated HTML/CSV
        # would be unparseable, so refuse it instead of emitting garbage.
        print("[!] -o - with a batch requires -f json (one JSON report "
              "per line).", file=sys.stderr)
        return 2
    out_dir = None
    if is_batch and not stdout_output:
        # Phase 88: -o may point at an existing directory (per-target
        # files inside), a fresh directory to create, or a file path whose
        # parent directory holds the per-target files.  Previously a
        # not-yet-existing -o DIR silently wrote reports into its parent
        # because dirname() was used before makedirs() could create it.
        if args.output and os.path.isdir(args.output):
            out_dir = args.output
        elif args.output and os.path.splitext(args.output)[1]:
            # Looks like a file (has an extension): use its parent.
            out_dir = os.path.dirname(args.output) or "."
        else:
            # Directory (existing or to-be-created) or "-o out/".
            out_dir = args.output or "."
        os.makedirs(out_dir, exist_ok=True)

    # Phase 176: resolve the AI-report options ONCE per run, pool instance
    # included.  Sharing one pool across targets means a cooldown earned on
    # target #1 (say an AMD 429) also protects targets #2..#N in the same
    # process, instead of each target re-discovering the same rate limit.
    from .cli_runner import ai_opts_from_args
    ai_opts: dict = ai_opts_from_args(args)

    # Run scan(s).
    total_findings = 0
    failed_targets: list[str] = []  # Phase 25-2: track per-target failures
    # Egress totals, for the exit code: how many requests the run actually put
    # on the wire, and how many never got a response.
    attempted_total = 0
    failed_total = 0
    # Phase 347: the reason behind `failed_total`.  Same instrument as the
    # counters above, filled from each Requester's tally, so the run-level
    # "Scan incomplete" line can name the cause instead of only the count.
    failure_reasons_total: dict[str, dict] = {}
    # Whether ANY scanner in this run actually reported egress numbers.  The
    # async engine returns a shim with no `.req`, and "not reported" must not be
    # read as "zero requests attempted" -- the first async measurement taken
    # after this rule landed showed 10/10 cases as `exit=3` for exactly that
    # reason, i.e. an honest-looking alarm raised by a missing instrument.
    egress_reported = False
    # --require-async implies --async: asking for a hard guarantee about the
    # engine is asking for that engine.  Kept as a separate flag rather than
    # a --async=strict enum so the existing flag keeps its exact meaning.
    if getattr(args, "require_async", False):
        args.async_mode = True
    is_async = bool(getattr(args, "async_mode", False))
    # Checked before any traffic is generated, not at the first URL: a batch
    # that died mid-way would have written reports from two different engines
    # under one flag.  Exit 3 = "this run cannot support your conclusion",
    # the same code the completeness gate uses.
    if getattr(args, "require_async", False):
        from .core.async_scanner import is_available as _async_available
        if not _async_available():
            from .cli_runner import _ASYNC_MISSING_REASON
            print(f"[!] --require-async: {_ASYNC_MISSING_REASON}. Refusing to "
                  "run the sync engine in its place.", file=sys.stderr)
            return 3

    # Phase 25-3: when --async is enabled with multiple URLs, run ALL URLs
    # through a single asyncio.run() call (one event loop, one aiohttp
    # session) instead of N separate asyncio.run() calls.  This avoids
    # N event-loop teardowns and N DNS/SSL cold starts.
    async_results: dict[str, object] = {}
    if (getattr(args, "async_mode", False) and len(urls) > 1
            and not all(checkpoint and checkpoint.is_scanned(u) for u in urls)):
        try:
            async_results = _run_async_batch(
                args, urls, requester, oob, progress, checkpoint,
                auth_state=auth_state)
        except Exception as e:
            _log.error("async batch failed: %s", e, exc_info=args.verbose)
            async_results = {}

    # --batch-workers validation (Phase 349).  Loud and before any traffic:
    # a typo'd value must not silently degrade to sequential or fork an
    # unbounded pool.
    _batch_workers = getattr(args, "batch_workers", None)
    if _batch_workers is None:
        _batch_workers = 1
    if _batch_workers < 1 or _batch_workers > 64:
        # `or 1` would swallow an explicit 0 -- a falsy value must reach
        # this range check like any other.
        raise SystemExit("--batch-workers requires an integer in [1, 64] "
                         f"(got {_batch_workers})")
    _use_parallel = (_batch_workers > 1 and len(urls) > 1 and not is_async)
    _batch_lock = None
    if _batch_workers > 1 and len(urls) > 1:
        if is_async:
            # The async batch loop drives all URLs through one event loop
            # (Phase 25-3); teaching it bounded target concurrency is its
            # own change.  Until then the flag must not pretend to apply.
            print("[!] --batch-workers: async batch concurrency is not "
                  "supported yet; scanning targets sequentially.", file=human())
        else:
            import threading as _threading
            _batch_lock = _threading.Lock()
            print(f"[*] --batch-workers {_batch_workers}: targets run "
                  "concurrently; the rate limit and request budget stay "
                  "global (shared).", file=human())

    def _scan_one_target(i, url):
        """Phase 349: one batch target.

        Verbatim extraction of the former inline loop body so
        ``--batch-workers N`` (N>1) can run several targets concurrently.
        Returns a stats dict instead of mutating the run-level accumulators
        (total_findings / failed_targets / ...) -- the drivers below fold
        those in; with workers=1 that fold happens inline and observable
        behavior (prints, report files, exit code) is unchanged.
        """
        st = {"url": url, "status": "ok", "findings": 0, "attempted": 0,
              "failed_requests": 0, "failure_reasons": [], "egress": False}
        if checkpoint and checkpoint.is_scanned(url) and url not in async_results:
            print(f"[*] Skipping already-scanned: {url}", file=human())
            st["status"] = "skipped"
            return st
        if len(urls) > 1:
            print(f"\n[{i+1}/{len(urls)}] {url}", file=human())

        # Phase 88 (P1): HAR entries carry their own method/body/cookies/
        # headers.  Apply them as per-target overrides on a shallow copy so
        # the global args (and every later target) stay untouched.
        scan_args = args
        if spec_targets:
            import copy as _copy
            scan_args = _copy.copy(args)
            tgt = spec_targets[i]
            scan_args.method = tgt["method"]
            scan_args.data = tgt.get("data", "")
            # Per-target cookie/header markers consumed by _run_scan to
            # derive a dedicated requester clone for this endpoint.
            scan_args._har_target = True
            scan_args.cookie = "; ".join(tgt["cookies"]) \
                if tgt.get("cookies") else getattr(args, "cookie", None)
            scan_args.har_headers = list(tgt.get("headers", []))

        # Phase 25-2: wrap the per-target scan so a single failing target
        # (connection refused, DNS failure, scanner bug, ...) does NOT abort
        # the whole batch.  The failure is recorded, reported in the final
        # summary, and counted towards the CI exit-code gate so a flaky
        # batch is visible to the operator instead of silently truncated.
        scanner = None
        try:
            # Phase 45: keep the authenticated session alive across URLs
            # (age-based refresh always; loss-detection probe when asked).
            if session_mgr is not None:
                try:
                    def _keepalive():
                        return session_mgr.keep_alive(
                            probe_url=url,
                            relogin_on_loss=getattr(
                                args, "auth_relogin_on_loss", False))
                    # Concurrent targets race the shared session refresh;
                    # serialize it only in the parallel driver.
                    if _batch_lock is not None:
                        with _batch_lock:
                            _ka = _keepalive()
                    else:
                        _ka = _keepalive()
                    if _ka:
                        _log.info("Session re-established for %s", url)
                except Exception as e:
                    _log.debug("session keep-alive failed: %s", e)
            if async_results:
                # Phase 25-3: use the pre-computed async batch result.
                scanner = async_results.get(url)
                if scanner is None:
                    raise RuntimeError(
                        "async batch scan did not produce a result for this URL")
            elif getattr(args, "async_mode", False):
                scanner = _run_async_scan(args, url, oob, progress,
                                          checkpoint, auth_state=auth_state)
            if scanner is None:
                scanner = _run_scan(scan_args, url, requester, oob,
                                    progress, checkpoint,
                                    auth_state=auth_state)
        except Exception as e:
            _log.error("Scan failed for %s: %s", url, e, exc_info=args.verbose)
            # Record the failure in the checkpoint so --resume doesn't
            # re-scan a target that crashed the scanner last time.
            if checkpoint:
                checkpoint.mark_scanned(url)
            st["status"] = "failed"
            return st

        st["findings"] = len(scanner.findings)
        _req = getattr(scanner, "req", None)
        _att = getattr(_req, "attempted_requests", None)
        # The async shim carries a real `Requester` (used for auth replay and
        # fast checks) whose counter used to stay 0, because the scan itself
        # speaks aiohttp. Reading that 0 as "nothing was attempted" put a
        # false `exit=3` on every async case -- an instrument that exists but
        # was never wired to the traffic is worse than a missing one, so the
        # gate only trusted egress numbers from the engine that made the
        # requests.
        #
        # Phase 208: _run_async_scan now copies the AsyncScanner's own
        # counters into that tally (cli_runner.py), so async traffic is
        # measured by the same instrument as sync.  Keep the zero-guard
        # anyway: a tally no engine filled must stay untrusted rather than
        # be read as "the target refused everything".
        #
        # `attempted_requests` is a property over the tally, so it is only a
        # count when the tally really holds one.  A caller-supplied scanner
        # (the batch tests inject a Mock) yields a Mock there, and comparing
        # that to 0 raised TypeError -- the completeness gate must never be
        # the thing that crashes a scan it is only supposed to describe.
        _att_count = _att if isinstance(_att, int) and not isinstance(
            _att, bool) else None
        if _att_count is not None and (_att_count > 0 or not is_async):
            st["egress"] = True
            st["attempted"] = _att_count
            _failed = getattr(_req, "failed_requests", 0)
            st["failed_requests"] = (_failed if isinstance(_failed, int)
                                     and not isinstance(_failed, bool) else 0)
            st["failure_reasons"] = (
                getattr(_req, "failure_reasons", None) or [])

        # Write report.
        if out_dir:
            # Phase 88: sanitise the per-target filename for the host
            # filesystem.  URLs contain ':' (and possibly other reserved
            # chars); on Windows ':' silently becomes an NTFS alternate
            # data stream, so ``http_127.0.0.1:8080_a.json`` created a
            # 0-byte ``http_127.0.0.1`` file with the report hidden in an
            # ADS -- the report appeared to vanish.  Replace every
            # filesystem-reserved character with '_'.
            import re as _re
            safe_name = url.replace("://", "_").replace("?", "_")
            safe_name = _re.sub(r'[\\/:*?"<>|\r\n\t]', "_", safe_name)
            safe_name = safe_name[:80].strip(". ")
            out_path = os.path.join(out_dir, f"{safe_name}.{args.format}")
        else:
            out_path = args.output

        meta = {"target": url, "ai": ai_opts,
                # Phase 347: why the requests that failed failed.  `requests
                # _failed` says how many; this says which.  A report that only
                # carries the count forces the reader to guess between a dead
                # host, a proxy and a TLS failure.
                "request_failure_reasons": (
                    getattr(_req, "failure_reasons", None) or []),
                # What the scope check refused to touch, so the report itself
                # records that part of the import was not scanned rather than
                # letting "0 findings" imply the whole spec was covered.
                "scope_dropped": [
                    {"url": d.get("url"), "host": d.get("host"),
                     "method": d.get("method", "GET")}
                    for d in scope_dropped[:20]],
                "scope_dropped_count": len(scope_dropped),
                # Set by the async path when it had to degrade to sync.  The
                # engine itself comes from the scanner in _write_report; this
                # is the "why" that makes the mismatch auditable instead of
                # just visible.
                "engine_fallback_reason": getattr(
                    args, "_engine_fallback_reason", None)}
        try:
            out_path = _write_report(scanner, url, out_path, args.format, meta)
        except OutputPipeClosed:
            # The reader left; do NOT mark this target (or the other 39 in
            # the batch) as "scan failed" -> exit 3.  main() ends the run.
            raise
        except Exception as e:
            _log.error("Report write failed: %s", e, exc_info=args.verbose)
            st["status"] = "failed"
            return st

        # Phase 360 follow-up: PoC artifacts are OPTIONAL side products.
        # They used to share the report writer's try/except, so a bad
        # --poc-dir (a file instead of a directory, or an unwritable path)
        # was reported as "Report write failed" and turned a completed scan
        # into exit 3.  Same family as the Phase 359 parent-directory bug:
        # an output-path problem must not lie about the scan verdict.
        if getattr(args, "poc_dir", None):
            try:
                # `-` is not a file: getmtime("-") would raise.
                import time as _time
                _generated = (_time.time() if out_path == "-"
                              else (out_path and os.path.getmtime(out_path)))
                meta.setdefault("generated", _generated)
                written = reportmod.write_poc_dir(
                    scanner.findings, url, meta,
                    _poc_dir_for(args.poc_dir, url))
                _log.warning("PoC artifacts: %d file(s) -> %s",
                             len(written), args.poc_dir)
            except (OSError, ValueError, TypeError) as e:
                print(f"[!] --poc-dir artifacts skipped: {e}",
                      file=sys.stderr)

        hi = sum(1 for f in scanner.findings
                 if (f.data if hasattr(f, "data") else f).get("severity") == "high")
        if len(urls) == 1:
            # Phase 359: `-o -` makes stdout the report channel; the human
            # summary moves to stderr so `| jq` sees nothing but the frame.
            # Phase 360: use human() like every other CLI print -- a local
            # ``summary_stream`` recomputed the same decision by hand was
            # exactly the seam that let cli_runner drift for one release.
            print(f"[+] Done. {len(scanner.findings)} finding(s) "
                  f"({hi} high). Report: {out_path}", file=human())
            if scanner.waf_name:
                print(f"[*] WAF detected: {scanner.waf_name}",
                      file=human())
        return st

    def _merge_target(st):
        """Fold one target's stats into the run-level accumulators."""
        nonlocal total_findings, attempted_total, failed_total
        nonlocal egress_reported
        if st["status"] == "skipped":
            return
        if st["status"] == "failed":
            failed_targets.append(st["url"])
            # A report-write failure still counted its scan stats in the
            # former inline body (the fold at the old 1807/1831 ran before
            # the report write); a scan failure contributed nothing (the
            # old `continue` preceded them).  st carries exactly that
            # distinction: findings/egress stay 0/False for scan failures.
        total_findings += st["findings"]
        if st["egress"]:
            egress_reported = True
            attempted_total += st["attempted"]
            failed_total += st["failed_requests"]
            # Phase 347: fold this target's causes into the run-level view.
            for _reason in st["failure_reasons"]:
                _slot = failure_reasons_total.setdefault(
                    _reason["reason"],
                    {"count": 0, "example": _reason.get("example", "")})
                _slot["count"] += _reason["count"]
                if not _slot["example"]:
                    _slot["example"] = _reason.get("example", "")

    if _use_parallel:
        from concurrent.futures import ThreadPoolExecutor, as_completed
        results = {}
        with ThreadPoolExecutor(max_workers=_batch_workers) as _ex:
            _futs = {_ex.submit(_scan_one_target, i, u): u
                     for i, u in enumerate(urls)}
            for _f in as_completed(_futs):
                _u = _futs[_f]
                try:
                    results[_u] = _f.result()
                except OutputPipeClosed:
                    # Phase 360: the reader left.  Not a target failure;
                    # main() ends the whole run cleanly.
                    raise
                except Exception as e:
                    # A bug escaping _scan_one_target must fail that target,
                    # not unwind the batch -- the same isolation contract the
                    # in-body try/except gives the sequential driver.
                    _log.error("Scan failed for %s: %s", _u, e,
                               exc_info=args.verbose)
                    if checkpoint:
                        checkpoint.mark_scanned(_u)
                    results[_u] = {"url": _u, "status": "failed",
                                   "findings": 0, "attempted": 0,
                                   "failed_requests": 0,
                                   "failure_reasons": [], "egress": False}
        # Merge in URL order so the summary lines and the failed-target list
        # are identical to the sequential run's regardless of finish order.
        for _u in urls:
            _merge_target(results[_u])
    else:
        for i, url in enumerate(urls):
            _merge_target(_scan_one_target(i, url))

    if getattr(args, "stop_at_cross_origin", False) and requester.egress.boundary_stops:
        # The boundary is a scope decision the operator made, so the refusals
        # are reported -- "0 findings" must never silently mean "we stopped at
        # someone else's host and never looked".
        print(f"\n[!] Authorization boundary: {len(requester.egress.boundary_stops)} "
              "cross-origin redirect(s) NOT followed:", file=human())
        for _stopped in requester.egress.boundary_stops:
            print(f"    - {_stopped}", file=human())

    if len(urls) > 1:
        # Phase 25-2: include the failure count in the batch summary so the
        # operator knows some targets were skipped due to errors.
        ok = len(urls) - len(failed_targets)
        print(f"\n[+] Batch complete: {len(urls)} target(s) "
              f"({ok} ok, {len(failed_targets)} failed), "
              f"{total_findings} total finding(s).", file=human())
        if failed_targets:
            print("[!] Failed targets:", file=human())
            for u in failed_targets:
                print(f"    - {u}", file=human())

    # Final checkpoint save.
    if checkpoint:
        checkpoint.save()
        if args.checkpoint or args.resume:
            print(f"[*] Checkpoint saved: {checkpoint.path}", file=human())

    # CI exit-code gate: if --exit-code is set and total findings >= threshold,
    # exit with non-zero so CI pipelines can fail the build.
    if args.exit_code > 0 and total_findings >= args.exit_code:
        print(f"\n[!] CI gate: {total_findings} findings >= threshold "
              f"{args.exit_code} -- exiting with code 1.", file=human())
        return 1

    # Exit 3: this run cannot support a negative conclusion.  Kept separate from
    # the findings gate (1) so a pipeline can tell "the target is vulnerable"
    # from "the target was never reached" -- which used to be indistinguishable,
    # because both wrote a 0-finding report and exited 0.  Not 2: argparse already
    # exits 2 on a usage error, and a caller that cannot tell "you passed a bad
    # flag" from "the scan proved nothing" has been handed a fake signal.
    if failed_targets:
        print(f"\n[!] Scan incomplete: {len(failed_targets)} target(s) raised "
              "and were not scanned. Exit 3.", file=sys.stderr)
        _print_failure_reasons(failure_reasons_total)
        return 3
    if not egress_reported:
        # Say that the completeness gate was offline.  A check that silently
        # declines to run is how an empty result reads as "verified clean"
        # while nothing examined the target.
        print("[*] Completeness check offline: this run's scanner reported no "
              "egress counters, so an empty result was not tested for "
              "'nothing reached the target'.", file=human())
    if total_findings == 0 and egress_reported and (
            attempted_total == 0 or failed_total >= attempted_total):
        print(f"\n[!] Scan incomplete: {failed_total} of {attempted_total} "
              "request(s) received no response and nothing was confirmed. "
              "'No findings' here is not evidence of absence. Exit 3.",
              file=sys.stderr)
        _print_failure_reasons(failure_reasons_total)
        return 3

    return 0


if __name__ == "__main__":
    sys.exit(main())
