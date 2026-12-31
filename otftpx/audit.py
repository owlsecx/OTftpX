

from __future__ import annotations
from .presence import path_entries, path_is_dir, path_is_file
from .deps import Any, Dict, List, Path, Set, Tuple, stat, time
from .answer_files import answer_credential_count, audit_autoinstall, audit_kickstart, audit_preseed
from .config import CONFIG
from .constants import __version__
from .daemons import audit_atftpd, audit_dnsmasq, audit_inetd, audit_tftpd_hpa, audit_xinetd
from .discovery import _file_text, sniff_kind
from .finding_model import ANSWER_KINDS, CONTENT_KINDS, PRODUCTS, SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .grub import audit_grub
from .helpers import read_text
from .kernel_cmdline import audit_ipxe
from .paths import Ctx, file_mode
from .pxelinux import audit_pxelinux
from .root_walk import walk_root
from .rules import finding
from .secrets import secret_scan
from .session import Session
from .ui import C, stamp

# ═══════════════════════════════════════════════════════════════
# ORCHESTRATION
# ═══════════════════════════════════════════════════════════════

def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"], f["file"], f["line"]))


def _safe_run(ff: List[Dict[str, Any]], fn: Any, display: str) -> Dict[str, Any]:
    try:
        f2, summ = fn()
        ff.extend(f2)
        return summ
    except Exception as e:  # never let one check kill the audit
        ff.append(finding("OTX-191", title="Internal check error", file=display, severity="info",
                          evidence=type(e).__name__ + ": " + str(e)))
        return {}

_FILE_AUDITORS: Dict[str, Any] = {
    "tftpd-hpa": audit_tftpd_hpa, "atftpd": audit_atftpd, "xinetd": audit_xinetd, "inetd": audit_inetd,
    "ipxe": audit_ipxe, "pxelinux": audit_pxelinux, "grub": audit_grub,
    "kickstart": audit_kickstart, "preseed": audit_preseed, "autoinstall": audit_autoinstall,
}

def _perm_check(sess: Session, p: Path, disp: str, kind: str, creds: int) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True):
        return ff
    try:
        served = str(p.resolve()) in sess.served
    except OSError:
        served = False
    if not served:
        m = file_mode(p)
        if m is not None and m & (stat.S_IWOTH | stat.S_IWGRP):
            ff.append(finding("OTX-156", file=disp, evidence="mode " + oct(m)[2:].zfill(4),
                              severity="high" if m & stat.S_IWOTH else "medium"))
    if kind in ANSWER_KINDS and creds:
        if served:
            ff.append(finding("OTX-151", file=disp, evidence=str(creds) + " credential line(s) in a served file"))
    return ff

def _report(target: str, path: str, kind: str, ff: List[Dict[str, Any]], summary: Dict[str, Any],
            t0: float) -> Dict[str, Any]:
    ff = sort_findings(dedupe(ff))
    return {
        "target": target, "path": path, "kind": kind, "role": PRODUCTS.get(kind, kind), "summary": summary,
        "findings": ff, "score": compute_score(ff), "elapsed": round(time.time() - t0, 3),
        "timestamp": stamp(utc=True) + "Z",
    }

def audit_file(sess: Session, kind: str, p: Path) -> Dict[str, Any]:
    t0 = time.time()
    disp = sess.ctx.display(p)
    ff: List[Dict[str, Any]] = []
    summary: Dict[str, Any] = {}
    try:
        text = read_text(p)
    except OSError as e:
        ff.append(finding("OTX-192", file=disp, evidence=str(e)))
        return _report(disp, str(p), kind, ff, summary, t0)
    fn = _FILE_AUDITORS[kind]
    summary = _safe_run(ff, lambda: fn(sess, p, text, disp), disp)
    if kind in CONTENT_KINDS and CONFIG.get("secret_scan", True):
        try:
            key = str(p.resolve())
        except OSError:
            key = str(p)
        if key not in sess.secret_scanned:
            ff.extend(secret_scan(text, disp))
            sess.secret_scanned.add(key)
    ff.extend(_perm_check(sess, p, disp, kind, answer_credential_count(summary)))
    ff.append(finding("OTX-190", file=disp, evidence=PRODUCTS.get(kind, kind) + ", " +
                      str(len(text.splitlines())) + " lines"))
    return _report(disp, str(p), kind, ff, summary, t0)

def audit_dnsmasq_group(sess: Session, paths: List[Path]) -> Dict[str, Any]:
    t0 = time.time()
    texts: List[Tuple[str, str]] = []
    ff: List[Dict[str, Any]] = []
    for p in paths:
        try:
            texts.append((sess.ctx.display(p), read_text(p)))
        except OSError as e:
            ff.append(finding("OTX-192", file=sess.ctx.display(p), evidence=str(e)))
    disp = sess.ctx.display(paths[0]) if len(paths) == 1 else sess.ctx.display(paths[0].parent) + "/ (+" + \
        str(len(paths) - 1) + ")"
    summary = _safe_run(ff, lambda: audit_dnsmasq(sess, paths, texts, disp), disp)
    for p in paths:
        ff.extend(_perm_check(sess, p, sess.ctx.display(p), "dnsmasq", 0))
    ff.append(finding("OTX-190", file=disp, evidence="dnsmasq TFTP/PXE, " + str(len(paths)) + " file(s)"))
    return _report(disp, str(paths[0]), "dnsmasq", ff, summary, t0)

def audit_root(sess: Session, real: Path, disp: str, kind: str, secure: bool) -> Dict[str, Any]:
    t0 = time.time()
    ff: List[Dict[str, Any]] = []
    summary = _safe_run(ff, lambda: walk_root(sess, real, disp, kind, secure), disp)
    src = sess.roots.get(disp, {}).get("src", [])
    if src:
        summary["referenced by"] = ", ".join(src)
    ff.append(finding("OTX-190", file=disp, evidence=PRODUCTS[kind] + ", " + str(summary.get("files", 0)) +
                      " file(s) walked"))
    return _report(disp, str(real), kind, ff, summary, t0)

def expand_input(p: Path, kind: str) -> List[Path]:
    if kind == "dnsmasq" and path_is_dir(p):
        return sorted(x for x in path_entries(p) if path_is_file(x) and not x.name.startswith("."))
    if kind in ("xinetd",) and path_is_dir(p):
        return sorted(x for x in path_entries(p) if path_is_file(x) and "tftp" in (_file_text(x) or ""))
    if kind in CONTENT_KINDS and path_is_dir(p):
        out = []
        for x in sorted(p.rglob("*")):
            if path_is_file(x) and sniff_kind(x, _file_text(x)) == kind:
                out.append(x)
        return out
    return [p]

def audit_targets(targets: Dict[str, List[Path]], ctx: Ctx) -> Dict[str, Any]:
    """targets: kind → list of files / directories."""
    sess = Session(ctx)
    reports: List[Dict[str, Any]] = []
    done: Set[str] = set()
    def key(p: Path) -> str:
        try:
            return str(p.resolve())
        except OSError:
            return str(p)
    # 1. daemons (register roots)
    for kind in ("tftpd-hpa", "atftpd", "xinetd", "inetd"):
        for p0 in targets.get(kind, []):
            for p in expand_input(p0, kind):
                if key(p) in done:
                    continue
                done.add(key(p))
                reports.append(audit_file(sess, kind, p))
    dm: List[Path] = []
    for p0 in targets.get("dnsmasq", []):
        dm.extend(x for x in expand_input(p0, "dnsmasq") if key(x) not in done)
    if dm:
        for x in dm:
            done.add(key(x))
        reports.append(audit_dnsmasq_group(sess, dm))
    # 2. roots (explicit + referenced)
    roots: List[Tuple[Path, str, str, bool]] = []
    seen_roots: Set[str] = set()
    for kind in ("tftproot", "httproot"):
        for p in targets.get(kind, []):
            d = ctx.display(p)
            secure = sess.roots.get(d, {}).get("secure", False)
            roots.append((p, d, kind, secure))
    if CONFIG.get("walk_roots", True):
        for d, e in sess.roots.items():
            roots.append((ctx.real(d), d, "tftproot", e["secure"]))
    for real, d, kind, secure in roots:
        k = key(real)
        if k in seen_roots:
            continue
        seen_roots.add(k)
        reports.append(audit_root(sess, real, d, kind, secure))
    # 3. content (explicit + discovered in walks)
    for kind in ("ipxe", "pxelinux", "grub", "kickstart", "preseed", "autoinstall"):
        cands: List[Path] = []
        for p0 in targets.get(kind, []):
            cands.extend(expand_input(p0, kind))
        cands.extend(sess.discovered.get(kind, []))
        for p in cands:
            if key(p) in done:
                continue
            done.add(key(p))
            reports.append(audit_file(sess, kind, p))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OTftpX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
