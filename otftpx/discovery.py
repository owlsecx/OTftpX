

from __future__ import annotations
from .presence import path_entries, path_is_dir, path_is_file
from .deps import Dict, List, Optional, Path, Tuple, re
from .config import CONFIG
from .finding_model import KIND_ORDER
from .helpers import is_text
from .knowledge import _DEFAULT_HTTP_ROOTS, _DEFAULT_TFTP_ROOTS

# ═══════════════════════════════════════════════════════════════
# CLASSIFICATION & DISCOVERY
# ═══════════════════════════════════════════════════════════════

_NAME_KINDS: List[Tuple[str, str]] = [   # (regex on "parent/name", kind) — first match wins
    (r"(^|/)tftpd-hpa$", "tftpd-hpa"), (r"(^|/)atftpd$", "atftpd"), (r"(^|/)inetd\.conf$", "inetd"),
    (r"^xinetd\.d/|(^|/)xinetd\.conf$", "xinetd"), (r"^dnsmasq\.d/|(^|/)dnsmasq[^/]*\.conf$", "dnsmasq"),
    (r"\.ipxe$", "ipxe"), (r"^pxelinux\.cfg/|(^|/)(isolinux|syslinux|pxelinux)\.cfg$", "pxelinux"),
    (r"(^|/)grub(-net)?\.cfg$|^grub/.*\.cfg$", "grub"),
    (r"\.ks$|(^|/)(anaconda-)?ks\.cfg$|(^|/)kickstart[^/]*\.cfg$", "kickstart"),
    (r"\.seed$|(^|/)[^/]*preseed[^/]*\.(cfg|txt)$", "preseed"),
    (r"(^|/)user-data$|(^|/)[^/]*autoinstall[^/]*\.ya?ml$", "autoinstall"),
]
_CONTENT_SNIFF: List[Tuple[str, str]] = [   # (regex on file head, kind)
    (r"\A\s*#!ipxe", "ipxe"), (r"^\s*d-i\s+\S+/\S+\s+\S+", "preseed"),
    (r"\A\s*#cloud-config|^autoinstall:\s*$", "autoinstall"), (r"^\s*rootpw\b|^%packages\b", "kickstart"),
    (r"^\s*menuentry\s+['\"]", "grub"), (r"(?i)^\s*(LABEL|DEFAULT|UI)\s+\S+[\s\S]*^\s*(APPEND|KERNEL)\b", "pxelinux"),
    (r"^\s*service\s+tftp\b", "xinetd"), (r"^\s*(enable-tftp|tftp-root\s*=|dhcp-boot\s*=|pxe-service\s*=)", "dnsmasq"),
]

def sniff_kind(p: Path, text: Optional[str] = None) -> Optional[str]:
    key = (p.parent.name + "/" + p.name).lower()
    for rx, kind in _NAME_KINDS:
        if re.search(rx, key):
            return kind
    for rx, kind in _CONTENT_SNIFF if text is not None else []:
        if re.search(rx, text[:4096], re.M):
            return kind
    return None

def _file_text(p: Path) -> Optional[str]:
    try:
        with open(p, "rb") as f:
            b = f.read(int(CONFIG.get("max_scan_bytes", 524288)))
    except OSError:
        return None
    if not is_text(b):
        return None
    return b.decode("utf-8", errors="replace")

def _safe_is(p: Path, kind: str) -> bool:
    """Path.is_file()/is_dir() that treat unreadable paths as absent instead of raising."""
    try:
        return path_is_file(p) if kind == "f" else path_is_dir(p)
    except OSError:
        return False


def discover(base: Path) -> Dict[str, List[Path]]:
    found: Dict[str, List[Path]] = {k: [] for k in KIND_ORDER}
    def add(kind: str, p: Path) -> None:
        if p not in found[kind]:
            found[kind].append(p)
    for rel, kind in (("etc/default/tftpd-hpa", "tftpd-hpa"), ("etc/default/atftpd", "atftpd"),
                      ("etc/inetd.conf", "inetd")):
        p = base / rel
        if _safe_is(p, "f"):
            t = _file_text(p) or ""
            if kind != "inetd" or re.search(r"^\s*(#<off>#)?\s*tftp\s", t, re.M):
                add(kind, p)
    xd = base / "etc/xinetd.d"
    if _safe_is(xd, "d"):
        for p in sorted(path_entries(xd)):
            if _safe_is(p, "f") and ("tftp" in p.name or "tftpd" in (_file_text(p) or "")):
                add("xinetd", p)
    dm = base / "etc/dnsmasq.conf"
    dmd = base / "etc/dnsmasq.d"
    cands = ([dm] if _safe_is(dm, "f") else []) + (sorted(x for x in path_entries(dmd) if _safe_is(x, "f")) if _safe_is(dmd, "d") else [])
    if any(re.search(r"^\s*(enable-tftp|tftp-root|dhcp-boot|pxe-service)", _file_text(c) or "", re.M) for c in cands):
        for c in cands:
            add("dnsmasq", c)
    for r in _DEFAULT_TFTP_ROOTS:
        p = base / r.lstrip("/")
        if _safe_is(p, "d"):
            add("tftproot", p)
    if CONFIG.get("scan_http_roots", True):
        for r in _DEFAULT_HTTP_ROOTS:
            p = base / r.lstrip("/")
            if _safe_is(p, "d"):
                add("httproot", p)
    return found
