

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Tuple, difflib, ipaddress, posixpath, re, shlex
from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# GENERIC HELPERS
# ═══════════════════════════════════════════════════════════════

def mask_secret(v: Any) -> str:
    """Mask a secret for display — keeps only a short prefix and the length."""
    s = str(v)
    if CONFIG.get("show_secrets"):
        return s
    if len(s) <= 4:
        return "****"
    keep = 2 if len(s) < 12 else 4
    return s[:keep] + "…" + "*" * 6 + " (" + str(len(s)) + " chars)"

def hash_kind(h: str, expect_hash: bool = True) -> Tuple[str, bool]:
    """Classify a crypt(3) style string → (label, weak?). Plain text → ('plaintext', True)."""
    s = (h or "").strip().strip("'\"")
    if not s:
        return "empty", True
    if s in ("!", "*", "!!", "!*") or s.startswith("!"):
        return "locked", False
    if s.startswith("$1$") or s.startswith("$apr1$") or s.startswith("$md5"):
        return "MD5-crypt", True
    if s.startswith("$4$"):
        return "SHA-1 (syslinux $4$)", True
    if s.startswith("$2a$") or s.startswith("$2b$") or s.startswith("$2y$") or s.startswith("$2x$"):
        return "bcrypt", False
    if s.startswith("$5$") or s.startswith("$6$"):
        m = re.match(r"^\$[56]\$rounds=(\d+)\$", s)
        if m and int(m.group(1)) < 5000:
            return "SHA-crypt (rounds=" + m.group(1) + ")", True
        return ("SHA-256-crypt" if s.startswith("$5$") else "SHA-512-crypt"), False
    if s.startswith("$y$") or s.startswith("$gy$") or s.startswith("$7$"):
        return "yescrypt/scrypt", False
    if s.startswith("grub.pbkdf2."):
        return "GRUB PBKDF2", False
    if expect_hash and re.fullmatch(r"[./0-9A-Za-z]{13}", s):
        return "DES-crypt", True
    if s.startswith("$"):
        return "unknown crypt", True
    return "plaintext", True

def hash_label(h: str) -> str:
    """Display form of a hash that never reveals it."""
    kind, _weak = hash_kind(h)
    s = (h or "").strip()
    if kind == "plaintext":
        return "plaintext " + mask_secret(s)
    if CONFIG.get("show_secrets"):
        return s
    m = re.match(r"^(\$[^$]+\$)", s)
    return (m.group(1) if m else "") + "… (" + kind + ")"

def host_scope(h: str) -> str:
    """Classify a listen host → any / loopback / private / public / name / iface."""
    h = (h or "").strip().strip("[]")
    if h in ("", "*", "0.0.0.0", "::", "0", "any", "INADDR_ANY"):
        return "any"
    if h in ("localhost",):
        return "loopback"
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return "name"
    if ip.is_unspecified:
        return "any"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private or ip.is_link_local:
        return "private"
    return "public"

def split_hostport(a: str) -> str:
    """'10.0.0.5:69' / '[::]:69' / ':69' / '0.0.0.0' → host part."""
    a = (a or "").strip()
    if a.startswith("["):
        return a[1:a.find("]")] if "]" in a else a[1:]
    if a.count(":") == 1:
        return a.split(":", 1)[0]
    if a.count(":") > 1:   # bare IPv6 (no port)
        return a
    return a

_WAN_IFACE_RE = re.compile(r"^(wan\d*|ppp\d+|wwan\d*|wwp\S*|pppoe\S*|internet|ext\d*|uplink\d*|outside)$", re.I)

def is_text(b: bytes) -> bool:
    return b"\x00" not in b[:4096]

def read_text(p: Path, limit: Optional[int] = None) -> str:
    lim = limit or int(CONFIG.get("max_scan_bytes", 524288))
    with open(p, "rb") as f:
        data = f.read(lim)
    return data.decode("utf-8", errors="replace")

def strip_comment(line: str, marks: str = "#") -> str:
    """Strip a trailing comment that is not inside quotes."""
    out, q = [], ""
    for i, ch in enumerate(line):
        if q:
            if ch == q:
                q = ""
        elif ch in "\"'":
            q = ch
        elif ch in marks and (i == 0 or line[i - 1].isspace()):
            break
        out.append(ch)
    return "".join(out).rstrip()

def shell_split(s: str) -> List[str]:
    try:
        return shlex.split(s, comments=False, posix=True)
    except ValueError:
        return s.split()

def parse_shell_vars(text: str) -> Dict[str, Tuple[str, int]]:
    """KEY="value" style defaults files → {KEY: (value, line)}."""
    out: Dict[str, Tuple[str, int]] = {}
    for n, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        m = re.match(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$", s)
        if not m:
            continue
        val = strip_comment(m.group(2)).strip()
        toks = shell_split(val)
        out[m.group(1)] = (" ".join(toks) if len(toks) != 1 else toks[0], n)
    return out

def norm_root(p: str) -> str:
    p = (p or "").strip().strip("'\"")
    if not p:
        return ""
    return posixpath.normpath(p) if p.startswith("/") else p

def suggest(word: str, choices: List[str]) -> str:
    m = difflib.get_close_matches(word, choices, n=1, cutoff=0.7)
    return (" — did you mean --" + m[0] + "?") if m else ""
