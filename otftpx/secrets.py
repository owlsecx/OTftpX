

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Tuple, re, struct
from .helpers import hash_label, mask_secret
from .knowledge import _PRIVKEY_RE, _SHADOW_RE, _TOKEN_PATTERNS
from .rules import finding

# ═══════════════════════════════════════════════════════════════
# SECRET SCANNING / BINARY INSPECTION
# ═══════════════════════════════════════════════════════════════

def secret_scan(text: str, disp: str) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for m in _PRIVKEY_RE.finditer(text):
        ln = text.count("\n", 0, m.start()) + 1
        ff.append(finding("OTX-144", file=disp, line=ln, evidence=m.group(1)))
        break
    for label, rx in _TOKEN_PATTERNS:
        for m in rx.finditer(text):
            ln = text.count("\n", 0, m.start()) + 1
            val = m.group(m.lastindex or 0) if m.lastindex else m.group(0)
            ff.append(finding("OTX-145", file=disp, line=ln, evidence=label + " " + mask_secret(val)))
            break
    m = _SHADOW_RE.search(text)
    if m:
        ln = text.count("\n", 0, m.start()) + 1
        user = m.group(0).split(":")[0]
        ff.append(finding("OTX-150", file=disp, line=ln, evidence=user + ":" + hash_label(m.group(1))))
    return ff

def pe_signed(p: Path) -> Optional[bool]:
    """PE/COFF: True if an Authenticode certificate table exists, False if not, None if not a PE."""
    try:
        with open(p, "rb") as f:
            head = f.read(4096)
        if len(head) < 0x40 or head[:2] != b"MZ":
            return None
        off = struct.unpack_from("<I", head, 0x3C)[0]
        if off + 24 + 2 > len(head) or head[off:off + 4] != b"PE\x00\x00":
            return None
        opt = off + 24
        magic = struct.unpack_from("<H", head, opt)[0]
        if magic == 0x10B:
            dd = opt + 96
        elif magic == 0x20B:
            dd = opt + 112
        else:
            return None
        nrva = struct.unpack_from("<I", head, dd - 4)[0]
        if nrva <= 4 or dd + 5 * 8 > len(head):
            return False
        _rva, size = struct.unpack_from("<II", head, dd + 4 * 8)
        return size > 0
    except (OSError, struct.error):
        return None

_VERSION_RES: List[Tuple[str, re.Pattern]] = [
    ("SYSLINUX", re.compile(rb"(?:PXELINUX|SYSLINUX|ISOLINUX|EXTLINUX) (\d+\.\d+)")),
    ("iPXE", re.compile(rb"iPXE (\d+\.\d+\.\d+)")),
    ("shim", re.compile(rb"\$Version: (\d+(?:\.\d+)?) \$")),
]

def _vtuple(v: str) -> Tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])

def binary_versions(p: Path) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    try:
        with open(p, "rb") as f:
            data = f.read(4 * 1024 * 1024)
    except OSError:
        return out
    for name, rx in _VERSION_RES:
        m = rx.search(data)
        if m:
            out.append((name, m.group(1).decode("ascii", "replace")))
    return out

def outdated(name: str, ver: str) -> bool:
    t = _vtuple(ver)
    if name == "SYSLINUX":
        return t < (6, 0)
    if name == "iPXE":
        return t < (1, 21)
    if name == "shim":
        return t < (15, 7)
    return False
