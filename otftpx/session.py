

from __future__ import annotations
from .presence import path_is_file
from .deps import Any, Dict, List, Optional, Path, Set, Tuple, re
from .finding_model import KIND_ORDER, sev_cap
from .helpers import host_scope, norm_root, read_text, split_hostport, strip_comment, suggest
from .knowledge import _ATFTPD_OPTS, _HPA_ALIASES, _HPA_OPTS, _HPA_SHORT, _SENSITIVE_PREFIXES, _SENSITIVE_ROOTS
from .paths import Ctx
from .rules import finding, passed

# ═══════════════════════════════════════════════════════════════
# AUDIT SESSION  (roots registered by daemons, served-file index)
# ═══════════════════════════════════════════════════════════════

class Session:
    def __init__(self, ctx: Ctx) -> None:
        self.ctx = ctx
        self.roots: Dict[str, Dict[str, Any]] = {}       # display path → {"secure": bool, "kind": str, "src": [...]}
        self.served: Set[str] = set()                     # resolved real paths of files in walked roots
        self.secret_scanned: Set[str] = set()
        self.discovered: Dict[str, List[Path]] = {k: [] for k in KIND_ORDER}
        self._wrappers: Optional[Tuple[bool, str]] = None

    def add_root(self, disp: str, secure: bool, kind: str, src: str) -> None:
        if not disp or not disp.startswith("/"):
            return
        e = self.roots.setdefault(disp, {"secure": True, "kind": kind, "src": []})
        e["secure"] = e["secure"] and secure
        if src not in e["src"]:
            e["src"].append(src)

    def wrappers(self) -> Tuple[bool, str]:
        """Is in.tftpd restricted by tcp_wrappers (hosts.deny ALL, or hosts.allow ... : deny)?"""
        if self._wrappers is None:
            self._wrappers = (False, "no in.tftpd rule in /etc/hosts.allow / hosts.deny")
            for name in ("/etc/hosts.deny", "/etc/hosts.allow"):
                p = self.ctx.real(name)
                try:
                    lines = read_text(p).splitlines() if path_is_file(p) else []
                except OSError:
                    lines = []
                for ln in lines:
                    s = strip_comment(ln).strip()
                    m = re.match(r"^([^:]+):\s*([^:]+)(:\s*deny)?", s, re.I)
                    if not m or not any(d.lower() in ("all", "in.tftpd", "tftpd", "tftp")
                                        for d in re.split(r"[\s,]+", m.group(1)) if d):
                        continue
                    if (name.endswith("deny") and m.group(2).strip().upper().startswith("ALL")) or m.group(3):
                        self._wrappers = (True, name.split("/")[-1] + ": " + s)
                        return self._wrappers
        return self._wrappers

# ═══════════════════════════════════════════════════════════════
# in.tftpd (tftpd-hpa) OPTION ENGINE
# ═══════════════════════════════════════════════════════════════

def parse_hpa_args(tokens: List[str]) -> Tuple[Dict[str, Any], List[str], List[str]]:
    """Parse in.tftpd argv → (options, directories, unknown-option strings)."""
    opts: Dict[str, Any] = {}
    dirs: List[str] = []
    unknown: List[str] = []
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t == "--":
            dirs.extend(tokens[i + 1:])
            break
        if t.startswith("--"):
            name, _, val = t[2:].partition("=")
            name = _HPA_ALIASES.get(name, name)
            if name not in _HPA_OPTS:
                unknown.append(t)
                i += 1
                continue
            if _HPA_OPTS[name][1]:
                if not val and i + 1 < len(tokens):
                    i += 1
                    val = tokens[i]
                opts[name] = val
            else:
                opts[name] = opts.get(name, 0) + 1 if name == "verbose" else True
            i += 1
            continue
        if t.startswith("-") and len(t) > 1:
            j = 1
            while j < len(t):
                ch = t[j]
                if ch not in _HPA_SHORT:
                    unknown.append("-" + ch)
                    j += 1
                    continue
                name, takes = _HPA_SHORT[ch]
                if takes:
                    val = t[j + 1:]
                    if not val and i + 1 < len(tokens):
                        i += 1
                        val = tokens[i]
                    opts[name] = val
                    break
                opts[name] = opts.get(name, 0) + 1 if name == "verbose" else True
                j += 1
            i += 1
            continue
        dirs.append(t)
        i += 1
    return opts, dirs, unknown

def _apply_cap(ff: List[Dict[str, Any]], cap: Optional[str]) -> None:
    for f in ff if cap else []:
        if f["severity"] not in ("info", "pass"):
            f["severity"] = sev_cap(f["severity"], cap)
            f["evidence"] += " (service disabled)"

def check_root_value(root: str, file: str, line: int, src: str) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    r = norm_root(root)
    if not r:
        return ff
    if r == "/":
        ff.append(finding("OTX-001", file=file, line=line, evidence=src + " root = /"))
    elif r in _SENSITIVE_ROOTS or any((r + "/").startswith(p) for p in _SENSITIVE_PREFIXES):
        ff.append(finding("OTX-002", file=file, line=line, evidence=src + " root = " + r))
    return ff

def check_remap(sess: Session, mapfile: str, file: str) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    p = sess.ctx.real(mapfile)
    try:
        if not path_is_file(p):
            return [finding("OTX-012", file=file, evidence="remap file " + mapfile + " not found",
                            title="Remap file not found")]
        text = read_text(p)
    except OSError as e:
        return [finding("OTX-192", file=mapfile, evidence=str(e))]
    for n, raw in enumerate(text.splitlines(), 1):
        s = strip_comment(raw).strip()
        if not s:
            continue
        parts = s.split()
        if len(parts) < 3 and not (len(parts) == 2 and parts[0] in ("e", "g", "i", "r", "s", "a")):
            continue
        repl = parts[2] if len(parts) >= 3 else ""
        if ".." in repl or (repl.startswith("/") and "s" not in parts[0]):
            ff.append(finding("OTX-010", file=sess.ctx.display(p), line=n, evidence=s[:120]))
    return ff

def analyze_hpa(sess: Session, tokens: List[str], file: str, line: int, src: str,
                address: Optional[str] = None, user: Optional[str] = None,
                standalone: bool = True, cap: Optional[str] = None) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Audit an in.tftpd argument vector. Returns (findings, summary)."""
    opts, dirs, unknown = parse_hpa_args(tokens)
    ff: List[Dict[str, Any]] = []
    secure = bool(opts.get("secure"))
    usr = str(opts.get("user") or user or "nobody")
    addr = opts.get("address", address)
    scope = host_scope(split_hostport(addr) if addr is not None else "")
    for d in dirs:
        ff.extend(check_root_value(d, file, line, src))
    if not dirs:
        ff.append(finding("OTX-012", file=file, line=line, evidence=src + ": no directory argument",
                          title="No TFTP directory given (defaults to /tftpboot)"))
        dirs = ["/tftpboot"]
    if opts.get("create"):
        ff.append(finding("OTX-003", file=file, line=line, severity="high" if secure else "critical",
                          evidence=src + ": --create" + ("" if secure else " without --secure")))
    um = str(opts.get("umask") or "")
    if re.fullmatch(r"0*[0-7]{1,3}", um) and (int(um, 8) & 0o022) != 0o022:
        ff.append(finding("OTX-004", file=file, line=line, severity=None if opts.get("create") else "low",
                          evidence="--umask " + um + ("" if opts.get("create") else " (uploads currently disabled)")))
    if not secure:
        ff.append(finding("OTX-005", file=file, line=line, evidence=src + ": " + (" ".join(tokens)[:100] or "(none)")))
    else:
        ff.append(passed("--secure chroot", file, line))
    if usr.split(".")[0].split(":")[0] in ("root", "0"):
        ff.append(finding("OTX-006", file=file, line=line, evidence=src + ": user " + usr))
    if opts.get("permissive"):
        ff.append(finding("OTX-009", file=file, line=line, evidence=src + ": --permissive"))
    if opts.get("map-file"):
        ff.extend(check_remap(sess, str(opts["map-file"]), file))
    if not opts.get("verbose") and not opts.get("verbosity"):
        ff.append(finding("OTX-011", file=file, line=line, evidence=src + ": no -v"))
    if addr is not None or standalone:
        if scope == "any":
            ff.append(finding("OTX-007", file=file, line=line,
                              evidence=src + ": address " + (str(addr) if addr else "(default :69)")))
        elif scope == "public":
            ff.append(finding("OTX-008", file=file, line=line, evidence=src + ": address " + str(addr)))
    for u in unknown:
        ff.append(finding("OTX-193", file=file, line=line, evidence=u + suggest(u.lstrip("-"), list(_HPA_OPTS))))
    for d in dirs:
        sess.add_root(norm_root(d), secure, "tftproot", src)
    _apply_cap(ff, cap)
    summary = {"daemon": "in.tftpd (tftpd-hpa)", "root": " ".join(dirs), "secure": secure,
               "create": bool(opts.get("create")), "user": usr, "address": addr if addr else "any:69",
               "verbose": bool(opts.get("verbose") or opts.get("verbosity"))}
    return ff, summary

# ═══════════════════════════════════════════════════════════════
# atftpd
# ═══════════════════════════════════════════════════════════════

def parse_atftpd_args(tokens: List[str]) -> Tuple[Dict[str, Any], List[str], List[str]]:
    opts: Dict[str, Any] = {}
    pos: List[str] = []
    unknown: List[str] = []
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t.startswith("--"):
            name, eq, val = t[2:].partition("=")
            if name not in _ATFTPD_OPTS:
                unknown.append(t)
            elif _ATFTPD_OPTS[name]:
                if not eq and i + 1 < len(tokens) and not tokens[i + 1].startswith("-"):
                    i += 1
                    val = tokens[i]
                opts[name] = val
            else:
                opts[name] = val or True
        elif t.startswith("-") and len(t) == 2:
            if t in ("-v",):
                opts["verbose"] = True
            elif t in ("-m",):
                opts["mtftp"] = tokens[i + 1] if i + 1 < len(tokens) else ""
                i += 1
            else:
                unknown.append(t)
        else:
            pos.append(t)
        i += 1
    return opts, pos, unknown

def analyze_atftpd(sess: Session, tokens: List[str], file: str, line: int, src: str,
                   address: Optional[str] = None, cap: Optional[str] = None
                   ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    opts, pos, unknown = parse_atftpd_args(tokens)
    ff: List[Dict[str, Any]] = []
    root = pos[-1] if pos else "/tftpboot"
    ff.extend(check_root_value(root, file, line, src))
    usr = str(opts.get("user") or "nobody.nogroup")
    if usr.split(".")[0].split(":")[0] in ("root", "0"):
        ff.append(finding("OTX-006", file=file, line=line, evidence=src + ": --user " + usr))
    if opts.get("no-source-port-checking"):
        ff.append(finding("OTX-020", file=file, line=line, evidence="--no-source-port-checking"))
    if not opts.get("no-multicast") and (opts.get("mcast-addr") or opts.get("mtftp")):
        ff.append(finding("OTX-021", file=file, line=line,
                          evidence="multicast " + str(opts.get("mcast-addr") or opts.get("mtftp"))))
    mt = str(opts.get("maxthread") or "")
    if mt.isdigit() and int(mt) >= 500:
        ff.append(finding("OTX-022", file=file, line=line, evidence="--maxthread " + mt))
    if opts.get("pcre"):
        ff.extend(check_remap(sess, str(opts["pcre"]), file))
    addr = opts.get("bind-address") or address
    scope = host_scope(split_hostport(str(addr))) if addr else "any"
    if scope == "any":
        ff.append(finding("OTX-007", file=file, line=line, evidence=src + ": no --bind-address"))
    elif scope == "public":
        ff.append(finding("OTX-008", file=file, line=line, evidence=src + ": --bind-address " + str(addr)))
    if not opts.get("verbose") and not opts.get("logfile"):
        ff.append(finding("OTX-011", file=file, line=line, evidence=src + ": no --verbose / --logfile"))
    for u in unknown:
        ff.append(finding("OTX-193", file=file, line=line, evidence=u + suggest(u.lstrip("-"), list(_ATFTPD_OPTS))))
    sess.add_root(norm_root(root), False, "tftproot", src)
    _apply_cap(ff, cap)
    return ff, {"daemon": "atftpd", "root": root, "user": usr, "address": addr or "any:69",
                "multicast": not opts.get("no-multicast")}
