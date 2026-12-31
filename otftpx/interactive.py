

from __future__ import annotations
from .presence import denied_notes
from .compare import DIFF_FORMATS, compare_reports, load_report, render_diff
from .accepted import apply_accepted, load_accepted
from .presence import path_is_dir, path_is_file
from .deps import Any, Dict, List, Optional, Path
from .audit import audit_targets, filter_min
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .constants import __author__, __license__, __version__, __website__
from .demo import run_demo
from .discovery import _file_text, discover, sniff_kind
from .finding_model import CATEGORIES, KIND_ORDER, PRODUCTS, SEVERITIES, _SEV_PENALTY, sev_label
from .helpers import hash_kind, hash_label
from .paths import Ctx
from .render import render_findings, render_result, top_actions
from .rules import RULES
from .save import _safe_name, offer_clipboard, offer_export, offer_save
from .templates import HARDENED_TEMPLATES, explain_rule
from .ui import C, ask, color, confirm, err, hint, info, menu_choice, ok, print_header, progress_bar, section, spinner_run, table, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str, must_dir: bool = False, allow_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not path_is_dir(p):
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not (path_is_file(p) or (allow_dir and path_is_dir(p))):
        err("Not found: " + str(p))
        return None
    return p

def _run_and_show(targets: Dict[str, List[Path]], ctx: Ctx, label: str = "") -> None:
    allp = [p for v in targets.values() for p in v]
    if not allp:
        warn("Nothing to audit.")
        return
    for i, p in enumerate(allp, 1):
        print(progress_bar(i, len(allp), label=ctx.display(p)[-40:]), end="\r")
    print()
    res = spinner_run(lambda: audit_targets(targets, ctx), "auditing")
    _show_result(res, label)

def _show_result(res: Dict[str, Any], label: str) -> None:
    res = _without_accepted(res)
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)

def _empty_targets() -> Dict[str, List[Path]]:
    return {k: [] for k in KIND_ORDER}

def _kind_for(p: Path) -> Optional[str]:
    if path_is_dir(p):
        if p.name in ("dnsmasq.d", "xinetd.d"):
            return p.name[:-2]
        return "httproot" if confirm("Is this an HTTP root (answer files / iPXE over HTTP)?", False) else "tftproot"
    kind = sniff_kind(p, _file_text(p))
    if kind:
        return kind
    keys = [k for k in KIND_ORDER if k not in ("tftproot", "httproot")]
    ch = menu_choice({str(i): PRODUCTS[k] for i, k in enumerate(keys, 1)}, "File type")
    return keys[int(ch) - 1] if ch else None

def module_audit_path() -> None:
    print_header("Audit a file or directory (type auto-detected)")
    hint("tftpd-hpa / atftpd defaults, xinetd.d/tftp, inetd.conf, dnsmasq.conf / dnsmasq.d, a TFTP root,")
    hint("*.ipxe, pxelinux.cfg/*, grub.cfg, kickstart, preseed or autoinstall user-data.")
    p = _ask_path("Path", allow_dir=True)
    kind = _kind_for(p) if p else None
    if not p or not kind:
        return
    ok("Detected: " + PRODUCTS.get(kind, kind))
    t = _empty_targets()
    t[kind].append(p)
    _run_and_show(t, Ctx(None), _safe_name(str(p)))

def _discover_and_run(base: Path, ctx: Ctx, label: str) -> None:
    info("Discovering TFTP / PXE configuration under " + str(base) + " ...")
    found = spinner_run(lambda: discover(base), "discovering")
    n = sum(len(v) for v in found.values())
    if not n:
        warn("No TFTP / PXE configuration found under " + str(base))
        return
    for k, v in found.items():
        for f in v:
            ok(k.ljust(11) + " " + ctx.display(f))
    _run_and_show(found, ctx, label)

def module_audit_offline() -> None:
    print_header("Audit an offline filesystem tree (--root)")
    hint("e.g. a mounted image or backup of the PXE server — absolute paths resolve inside the root.")
    p = _ask_path("Root directory", must_dir=True)
    if not p:
        return
    ctx = Ctx(str(p))
    _discover_and_run(ctx.root or p, ctx, _safe_name(str(p)))

def module_scan_local() -> None:
    print_header("Scan this host")
    hint("Reads /etc/default, /etc/xinetd.d, /etc/dnsmasq*, /srv/tftp, /var/lib/tftpboot ... Read-only, no network.")
    _discover_and_run(Path("/"), Ctx(None), "localhost")

def module_category_view() -> None:
    res = _LAST.get("result")
    if not res:
        warn("Run an audit first.")
        return
    print_header("Findings by category")
    keys = list(CATEGORIES)
    opts = {str(i): CATEGORIES[k] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Category")
    if not ch:
        return
    cat = keys[int(ch) - 1]
    for r in res["reports"]:
        print_header(r["target"])
        render_findings(r, verbose=True, categories=[cat])

def module_hash_check() -> None:
    print_header("Password hash checker")
    hint("Classifies a crypt(3) / GRUB PBKDF2 string offline. The value is never stored or printed in full.")
    import getpass
    h = getpass.getpass(color("  [»] Hash or password string: ", C.CYAN))
    kind, weak = hash_kind(h) if h else ("", False)
    if h and weak:
        print("  │ " + sev_label("critical" if kind == "plaintext" else "high") + " " +
              ("not a hash — would be stored in plaintext" if kind == "plaintext" else "weak scheme: " + kind))
    elif h:
        ok("Strong scheme: " + kind + "  (" + hash_label(h) + ")")
    hint("Generate: mkpasswd -m sha-512   |   GRUB: grub-mkpasswd-pbkdf2")

def module_rules() -> None:
    print_header("Rule catalogue")
    rows = []
    for rid, r in sorted(RULES.items()):
        rows.append([rid, sev_label(r["severity"]), r["product"], r["title"], r["cwe"], r["mitre"]])
    table(["ID", "Severity", "Product", "Title", "CWE", "ATT&CK"], rows, max_col=56)
    print()
    info(str(len(RULES)) + " rules.")

def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule ID (e.g. OTX-005 or 5)")
    txt = explain_rule(rid) if rid else None
    if not txt:
        err("Unknown rule: " + rid)
        return
    print(color(txt, C.WHITE))

def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    if rc == 0:
        ok("Demo exit code 0")
    else:
        err("Demo exit code " + str(rc))

def module_hardening_template() -> None:
    print_header("Hardened configuration templates")
    keys = list(HARDENED_TEMPLATES)
    opts = {str(i): k for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Template")
    if not ch:
        return
    fname, text = HARDENED_TEMPLATES[keys[int(ch) - 1]]
    print(color(text, C.GREEN))
    offer_save(text, fname)
    offer_clipboard(text)

def _without_accepted(res: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts, and say what could not be read."""
    if CONFIG.get("accept_file"):
        try:
            res = apply_accepted(res, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return dict(res, notes=(res.get("notes") or []) + denied_notes())


def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OTftpX; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(load_report(old), load_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "otftpx-comparison.html")


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 100000000:
                        raise ValueError("value must be 1–100000000")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OTftpX")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : {__license__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print()
    hint("Offline by design: files are only read — never modified, no network connections, no TFTP probes.")
    hint("Scope: TFTP / PXE server only. DHCP scopes → ODhcpX, local boot chain → OBootX, filtering → OFirewall.")
    hint("Passwords, hashes, keys and tokens are always masked unless show_secrets is enabled.")
    hint("Audit only systems you own or are authorised to assess.")
