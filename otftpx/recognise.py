from __future__ import annotations

import re
from pathlib import Path
from typing import Any, List, Tuple

from .presence import path_is_file

# ═══════════════════════════════════════════════════════════════
# IS IT A CONFIGURATION OF THIS PRODUCT AT ALL?
# ═══════════════════════════════════════════════════════════════

# One setting that only such a configuration has is enough. A file without any
# is not graded: no finding in it would look like a hardened system.
_KNOWN = re.compile(r"""^\s*(?:TFTP_\w+|OPTIONS|USE_INETD|enable-tftp|tftp-\w+|dhcp-boot|pxe-\w+|dhcp-\w+|interface|listen-address|port|bind-\w+|no-dhcp\S*)\s*(?:=|$) | ^\s*service\s+tftp\b | ^\s*(?:dgram\s+udp|tftp\s+(?:dgram|udp)) | ^\#!ipxe | ^\s*(?:DEFAULT|LABEL|KERNEL|APPEND|PROMPT|TIMEOUT|MENU|LINUX|INITRD|menuentry|linux(?:16|efi)?|initrd(?:16|efi)?|set\s+\w+|submenu)\b | ^\s*(?:d-i|tasksel|debconf|popularity-contest)\s+\S | ^\s*(?:rootpw|user|repo|url|install|autopart|clearpart|firewall|selinux|network|bootloader|part|reboot|authselect|lang|keyboard|timezone|%packages|%post|%pre)\b | ^\s*(?:autoinstall|identity|storage|late-commands|early-commands|users|ssh)\s*: | ^\#cloud-config | ^\s*(?:chain|imgfetch|kernel|boot|dhcp|sanboot)\b | ^\s*(?:r|rg|rgi|ri|a|e|b|g)\s+\S+\s+\S+\s*$""", re.I | re.M | re.X)
_LIMIT = 2_000_000


def why_unknown(path: Path) -> str:
    """Reason why a file or directory cannot be graded, "" if it can."""
    try:
        files = [path] if path_is_file(path) else sorted(p for p in path.rglob("*") if path_is_file(p))[:2000]
    except OSError as e:
        return e.strerror or str(e)
    if not files:
        return "empty directory" if path.is_dir() else "cannot be read"
    denied = ""
    for p in files:
        try:
            with open(p, "rb") as fh:
                text = fh.read(_LIMIT).decode("utf-8", "replace")
        except OSError as e:
            denied = e.strerror or str(e)
            continue
        if _KNOWN.search(text):
            return ""
    return denied or "no TFTP / PXE setting in it"


def known_only(paths: Any, skipped: List[Tuple[Path, str]], leave: Tuple[str, ...] = ()) -> Any:
    """The same list (or dict of lists) without unknown files; those go to `skipped`."""
    if isinstance(paths, dict):
        return {k: v if k in leave else known_only(v, skipped) for k, v in paths.items()}
    out = []
    for p in paths:
        reason = why_unknown(p)
        if reason:
            skipped.append((p, reason))
        else:
            out.append(p)
    return out
