

from __future__ import annotations
from .accepted import apply_accepted, load_accepted
from .compare import DIFF_FORMATS, compare_reports, load_report, render_diff
from .ui import _strip_ansi






from .recognise import known_only
from .presence import denied_notes
import io
import contextlib
from .presence import path_exists, path_is_dir, path_is_file
from . import ui
from .deps import List, Optional, Path, Tuple, argparse, csv, io, json, sys
from .audit import audit_targets, filter_min, worst_severity
from .config import CONFIG
from .constants import __version__, __website__
from .demo import run_demo
from .discovery import _file_text, discover, sniff_kind
from .export import EXPORTERS, _md_esc
from .finding_model import SEVERITIES, sev_at_least
from .interactive import _empty_targets
from .paths import Ctx
from .render import render_result
from .rules import RULES
from .templates import HARDENED_TEMPLATES, explain_rule, template_text

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OTftpX --tftpd-hpa /etc/default/tftpd-hpa             audit tftpd-hpa (+ walks its TFTP root)
  OTftpX --xinetd /etc/xinetd.d/tftp --inetd /etc/inetd.conf
  OTftpX --dnsmasq /etc/dnsmasq.d                       dnsmasq TFTP / PXE options only
  OTftpX --tftp-root /srv/tftp                          permission / secret walk of a TFTP root
  OTftpX -i boot.ipxe -i pxelinux.cfg/default -i ks.cfg  auto-detect file types
  OTftpX --root /mnt/pxe-image                          discover & audit an offline tree
  OTftpX --scan                                         discover configs on this host
  OTftpX --root /mnt/img --sarif -o otftpx.sarif --min-severity medium --fail-on high
  OTftpX --list-rules --format md
  OTftpX --explain OTX-070
  OTftpX --template pxelinux > pxelinux.cfg/default
  OTftpX --demo                                         self-test (exit 3 if a detection is missed)

  OTftpX … -o report.html --accept accepted.json      known exceptions stay out of the score
  OTftpX … --baseline old.json                        what is new, what was resolved
exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _list_rules_text(fmt: str) -> str:
    rules = [RULES[k] for k in sorted(RULES)]
    if fmt in ("json", "sarif"):
        return json.dumps(rules, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "product", "title", "cwe", "mitre", "remediation"])
        for r in rules:
            w.writerow([r["id"], r["severity"], r["category"], r["product"], r["title"], r["cwe"], r["mitre"],
                        r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Product | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|---|"]
        for r in rules:
            L.append("| " + " | ".join([r["id"], r["severity"], r["product"], r["category"], _md_esc(r["title"]),
                                        r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in rules:
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["product"].ljust(12) +
                 r["category"].ljust(11) + r["title"] +
                 ("  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]" if r["cwe"] or r["mitre"] else ""))
    return "\n".join(L)

def _resolve_input(ctx: Ctx, c: str) -> Optional[Path]:
    p = ctx.real(c) if (ctx.root and c.startswith("/") and not path_exists(Path(c).expanduser())) else Path(c).expanduser()
    return p if (path_is_file(p) or path_is_dir(p)) else None

_CLI_KINDS: List[Tuple[str, str, str]] = [
    ("tftpd-hpa", "tftpd_hpa", "tftpd-hpa defaults file (/etc/default/tftpd-hpa)"),
    ("atftpd", "atftpd", "atftpd defaults file (/etc/default/atftpd)"),
    ("xinetd", "xinetd", "xinetd tftp service file or xinetd.d directory"),
    ("inetd", "inetd", "inetd.conf containing a tftp line"),
    ("dnsmasq", "dnsmasq", "dnsmasq.conf or dnsmasq.d directory (TFTP/PXE options only)"),
    ("tftp-root", "tftproot", "TFTP root directory to walk"),
    ("http-root", "httproot", "HTTP boot / answer-file root to walk"),
    ("ipxe", "ipxe", "iPXE script (or directory of scripts)"),
    ("pxelinux", "pxelinux", "PXELINUX config (pxelinux.cfg/* or directory)"),
    ("grub", "grub", "GRUB netboot grub.cfg"),
    ("kickstart", "kickstart", "kickstart answer file"),
    ("preseed", "preseed", "Debian preseed file"),
    ("autoinstall", "autoinstall", "Subiquity autoinstall / cloud-init user-data"),
]


def _show_diff(diff: Dict[str, Any], fmt: str, args: argparse.Namespace) -> int:
    """Print or save a comparison; --fail-on looks at the new findings."""
    if fmt not in DIFF_FORMATS:
        print(f"[ERROR] a comparison cannot be written as {fmt}", file=sys.stderr)
        return 1
    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(DIFF_FORMATS[fmt](diff), args.output)
    else:
        render_diff(diff)
    floor = args.fail_on or CONFIG.get("fail_on", "none")
    if floor != "none" and any(sev_at_least(f["severity"], floor) for f in diff["added"]):
        print(f"[FAIL] new finding at or above --fail-on '{floor}'", file=sys.stderr)
        return 2
    return rc


def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OTftpX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OTftpX — offline, read-only TFTP / PXE network-boot server configuration auditor")
    for flag, dest, helptext in _CLI_KINDS:
        parser.add_argument("--" + flag, dest="k_" + dest.replace("-", "_"), metavar="PATH", action="append",
                            help=helptext + " (repeatable)")
    parser.add_argument("-i", "--input", metavar="PATH", action="append",
                        help="any supported file — type is auto-detected (repeatable)")
    parser.add_argument("-r", "--root", metavar="DIR",
                        help="offline filesystem root; discover configs & resolve paths inside it")
    parser.add_argument("--scan", action="store_true", help="discover configs on this host (or under --root)")
    parser.add_argument("--no-walk", action="store_true", help="do not walk TFTP roots referenced by daemons")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5],
                        help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    for short in ("json", "sarif", "md", "csv", "html"):
        parser.add_argument("--" + short, action="store_true", help="shortcut for --format " + short)
    parser.add_argument("-o", "--output", metavar="FILE",
                        help="write the report to a file; its ending decides the format")
    parser.add_argument("--accept", metavar="FILE", help="JSON list of accepted findings (see the README)")
    parser.add_argument("--baseline", metavar="OLD.json",
                        help="audit, then show what is new and what was resolved since a saved report")
    parser.add_argument("--compare", nargs=2, metavar=("OLD.json", "NEW.json"), help="compare two saved reports")
    parser.add_argument("--no-perms", action="store_true", help="skip permission checks")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. OTX-070)")
    parser.add_argument("--template", nargs="?", const="all", choices=["all"] + list(HARDENED_TEMPLATES),
                        help="print a hardened configuration template")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OTftpX {__version__} — Professional Edition ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        ui._NO_COLOR = True
    if args.no_perms:
        CONFIG["check_perms"] = False
    if args.no_walk:
        CONFIG["walk_roots"] = False
    if args.show_secrets:
        CONFIG["show_secrets"] = True
    by_name = Path(args.output).suffix.lower().lstrip(".") if args.output else ""
    fmt = next((k for k in EXPORTERS if k != "txt" and getattr(args, k, False)), "") or args.format or (
        by_name if by_name in EXPORTERS else "txt")
    if args.compare:
        try:
            return _show_diff(compare_reports(*map(load_report, args.compare)), fmt, args)
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.explain:
        txt = explain_rule(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        return _emit(template_text(args.template), args.output)
    if args.demo:
        if fmt != "txt":
            print("[ERROR] --demo writes plain text only", file=sys.stderr)
            return 1
        if not args.output:
            return run_demo(verbose=not args.quiet)
        with contextlib.redirect_stdout(io.StringIO()) as shown_text:
            rc = run_demo(verbose=not args.quiet)
        return _emit(_strip_ansi(shown_text.getvalue()), args.output) or rc

    if args.root and not path_is_dir(Path(args.root).expanduser()):
        print(f"[ERROR] --root is not a directory: {args.root}", file=sys.stderr)
        return 1
    ctx = Ctx(args.root)
    targets = _empty_targets()
    for _flag, dest, _h in _CLI_KINDS:
        for c in getattr(args, "k_" + dest.replace("-", "_")) or []:
            p = _resolve_input(ctx, c)
            if p is None:
                print(f"[ERROR] not found: {c}", file=sys.stderr)
                return 1
            targets[dest.replace("_", "-")].append(p)
    for c in args.input or []:
        p = _resolve_input(ctx, c)
        if p is None:
            print(f"[ERROR] not found: {c}", file=sys.stderr)
            return 1
        kind = "tftproot" if path_is_dir(p) else sniff_kind(p, _file_text(p))
        if not kind:
            print(f"[ERROR] cannot detect file type of {c}; use an explicit --<type> option", file=sys.stderr)
            return 1
        targets[kind].append(p)
    named = {str(p) for p in [p for v in targets.values() for p in v]}
    if args.root or args.scan:
        base = ctx.root if ctx.root else Path("/")
        found = discover(base)
        known = {str(p.resolve()) for g in targets.values() for p in g}
        for k, v in found.items():
            for p in v:
                if str(p.resolve()) not in known:
                    targets[k].append(p)
        if not any(found.values()):
            print(f"[!] no TFTP / PXE configuration discovered under {base}", file=sys.stderr)
    if not any(targets.values()):
        if args.root or args.scan:
            return 1
        parser.print_help()
        return 0

    accepted = []
    if args.accept or CONFIG.get("accept_file"):
        try:
            accepted = load_accepted(args.accept or CONFIG["accept_file"])
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    skipped: List[Tuple[Path, str]] = []
    targets = known_only(targets, skipped, leave=('tftproot', 'httproot', 'tftp-root', 'http-root'))
    for p, why in skipped:
        print(("[ERROR] " if str(p) in named else "[!] skipped, ") + f"not graded: {p} ({why})", file=sys.stderr)
    if not (any(targets.values())):
        return 1
    result = audit_targets(targets, ctx)
    if not result["reports"]:
        print("[ERROR] nothing to audit", file=sys.stderr)
        return 1
    if accepted:
        result = apply_accepted(result, accepted)
    result["notes"] = (result.get("notes") or []) + denied_notes()
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = dict(filter_min(result, min_sev), min_severity=min_sev)
    if args.baseline:
        try:
            return _show_diff(compare_reports(load_report(args.baseline), shown), fmt, args)
        except (OSError, ValueError) as e:
            print(f"[ERROR] {e}", file=sys.stderr)
            return 1
    rc = 1 if any(str(p) in named for p, _ in skipped) else 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output) or rc
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc
