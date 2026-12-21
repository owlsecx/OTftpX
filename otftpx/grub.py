

from __future__ import annotations
from .deps import Any, Dict, List, Path, Tuple, re
from .helpers import mask_secret, strip_comment
from .kernel_cmdline import cmdline_checks, is_auto_install
from .rules import finding, passed
from .session import Session

# ═══════════════════════════════════════════════════════════════
# GRUB NETBOOT MENUS
# ═══════════════════════════════════════════════════════════════

_GRUB_HTTP_RE = re.compile(r"^(linux|linuxefi|linux16|kernel|initrd|initrdefi|initrd16|configfile|source|chainloader)"
                           r"\s+\(?https?[,)]|^set\s+(root|prefix)\s*=\s*['\"]?\(?http[,)]")

def audit_grub(sess: Session, path: Path, text: str, disp: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    g: Dict[str, Any] = {"superusers": None, "pbkdf2": 0, "default": None, "timeout": None, "check_signatures": None}
    plain: List[Tuple[str, str, int]] = []
    entries: List[Dict[str, Any]] = []
    for n, raw in enumerate(text.splitlines(), 1):
        s = strip_comment(raw).strip()
        m = re.match(r"^set\s+(superusers|default|timeout|check_signatures)\s*=\s*['\"]?([^'\"]*)['\"]?", s)
        if m:
            g[m.group(1)] = (m.group(2).strip(), n)
            continue
        m = re.match(r"^(password_pbkdf2|password)\s+(\S+)\s+(\S+)", s)
        if m:
            g["pbkdf2"] += int(m.group(1) == "password_pbkdf2")
            if not m.group(3).startswith("grub.pbkdf2."):
                plain.append((m.group(2), m.group(3), n))
            continue
        if _GRUB_HTTP_RE.match(s):
            ff.append(finding("OTX-086", file=disp, line=n, evidence=s[:80]))
        m = re.match(r"^(menuentry|submenu)\s+(['\"])(.*?)\2", s)
        if m:
            entries.append({"title": m.group(3), "line": n, "linux": ""})
            continue
        m = re.match(r"^(linux|linuxefi|linux16|kernel)\s+\S+\s*(.*)$", s)
        if m:
            if not entries:
                entries.append({"title": "(top-level)", "line": n, "linux": ""})
            entries[-1].update(linux=m.group(2), linux_line=n)
    su = g["superusers"]
    protected = bool(su and su[0]) and (g["pbkdf2"] > 0 or bool(plain))
    if not protected:
        ff.append(finding("OTX-080", file=disp, line=su[1] if su else 0,
                          evidence="superusers set but no password line" if su else "no set superusers"))
    else:
        ff.append(passed("GRUB superusers + password", disp, su[1]))
    for user, pw, n in plain:
        ff.append(finding("OTX-071", file=disp, line=n, evidence="password " + user + " " + mask_secret(pw)))
    cs = g["check_signatures"]
    if cs and cs[0].lower() in ("no", "0", "false", "off"):
        ff.append(finding("OTX-085", file=disp, line=cs[1], evidence="check_signatures=" + cs[0]))
    for e in entries:
        if e["linux"]:
            ff.extend(cmdline_checks(e["linux"], disp, e["linux_line"], protected, "menuentry '" + e["title"][:40] + "'"))
    dv = g["default"][0] if g["default"] else ""
    de = None
    if entries:
        de = entries[int(dv)] if dv.isdigit() and int(dv) < len(entries) else \
            next((e for e in entries if e["title"] == dv), entries[0] if not dv else None)
    tmo = g["timeout"][0] if g["timeout"] else "-"
    if de and de["linux"] and is_auto_install(de["linux"]) and not tmo.startswith("-"):
        ff.append(finding("OTX-077", file=disp, line=de["line"],
                          evidence="default menuentry '" + de["title"][:40] + "' auto-installs (timeout " + tmo + ")"))
    return ff, {"menu": "GRUB", "entries": len(entries), "superusers": su[0] if su else "-", "pbkdf2": g["pbkdf2"],
                "check_signatures": cs[0] if cs else "unset", "timeout": tmo}
