

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Tuple, re
from .helpers import hash_kind, hash_label, mask_secret
from .kernel_cmdline import cmdline_checks, is_auto_install
from .rules import finding, passed
from .session import Session

# ═══════════════════════════════════════════════════════════════
# PXELINUX / SYSLINUX MENUS
# ═══════════════════════════════════════════════════════════════

def parse_pxelinux(text: str) -> Dict[str, Any]:
    g: Dict[str, Any] = {"labels": [], "pw_lines": []}
    cur: Optional[Dict[str, Any]] = None
    for n, raw in enumerate(text.splitlines(), 1):
        parts = raw.strip().split(None, 1)
        if not parts or parts[0].startswith("#"):
            continue
        kw, rest = parts[0].upper(), (parts[1].strip() if len(parts) > 1 else "")
        if kw == "MENU":
            sub = (rest.split(None, 1) + [""])[:2]
            skw, srest = sub[0].upper(), sub[1].strip()
            m = re.match(r"(?i)^PASSWD\s+(\S+)", srest)
            if skw == "MASTER" and m:
                g["master"] = (m.group(1), n)
                g["pw_lines"].append((m.group(1), n, "MENU MASTER PASSWD"))
            elif skw == "PASSWD":
                g["pw_lines"].append(((srest.split() or [""])[0], n, "MENU PASSWD"))
                if cur is not None:
                    cur["passwd"] = srest
            elif skw == "DEFAULT" and cur is not None:
                cur["menu_default"] = True
        elif kw == "LABEL" or (kw in ("KERNEL", "LINUX") and cur is None):
            cur = {"name": rest if kw == "LABEL" else "(global)", "line": n, "append": "", "append_line": n,
                   "passwd": None, "menu_default": False}
            g["labels"].append(cur)
        elif kw == "APPEND" and cur is not None:
            cur.update(append=rest, append_line=n)
        elif kw == "APPEND":
            g.setdefault("global_append", (rest, n))
        elif kw in ("ALLOWOPTIONS", "NOESCAPE", "PROMPT", "TIMEOUT", "TOTALTIMEOUT", "DEFAULT", "ONTIMEOUT", "UI"):
            g[kw.lower().replace("total", "")] = (rest, n)
    return g

def audit_pxelinux(sess: Session, path: Path, text: str, disp: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    g = parse_pxelinux(text)
    allow = g.get("allowoptions", ("1", 0))[0].strip()
    protected = bool(g.get("master")) or allow == "0"
    if not protected:
        ff.append(finding("OTX-070", file=disp, line=g.get("default", ("", 0))[1],
                          evidence="no MENU MASTER PASSWD, ALLOWOPTIONS " + allow + ", " + str(len(g["labels"])) +
                          " label(s)" + (", PROMPT 1" if g.get("prompt", ("0",))[0].strip() == "1" else "")))
    else:
        ff.append(passed("menu protected (" + ("MENU MASTER PASSWD" if g.get("master") else "ALLOWOPTIONS 0") + ")", disp))
    for pw, n, where in g["pw_lines"]:
        kind, weak = hash_kind(pw)
        if weak:
            ff.append(finding("OTX-071" if kind == "plaintext" else "OTX-072", file=disp, line=n,
                              evidence=where + " " + (mask_secret(pw) if kind == "plaintext" else hash_label(pw))))
    if g.get("global_append"):
        ff.extend(cmdline_checks(g["global_append"][0], disp, g["global_append"][1], protected, "global APPEND"))
    for lb in g["labels"]:
        ff.extend(cmdline_checks(lb["append"], disp, lb["append_line"], protected or bool(lb["passwd"]),
                                 "LABEL " + lb["name"]))
    dname = (g.get("ontimeout") or g.get("default") or ("",))[0].split()[:1]
    dl = next((lb for lb in g["labels"] if lb["menu_default"]), None) or \
        next((lb for lb in g["labels"] if dname and lb["name"].lower() == dname[0].lower()), None)
    timeout = g.get("timeout", ("0",))[0].strip()
    if dl and is_auto_install(dl["append"]) and not dl["passwd"]:
        ff.append(finding("OTX-077", file=disp, line=dl["line"],
                          evidence="default LABEL " + dl["name"] + " (timeout " + timeout + ") auto-installs"))
    return ff, {"menu": "PXELINUX", "labels": len(g["labels"]), "master passwd": bool(g.get("master")),
                "allowoptions": allow, "default": dname[0] if dname else "-", "timeout": timeout}
