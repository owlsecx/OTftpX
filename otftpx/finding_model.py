

from __future__ import annotations
from .deps import Dict, List, Set
from .ui import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {"critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0, "pass": 0,}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}

CATEGORIES: Dict[str, str] = {
    "root":       "TFTP Root & Path Confinement",
    "daemon":     "TFTP Daemon Options",
    "access":     "Network Exposure & Access Control",
    "dnsmasq":    "dnsmasq TFTP / PXE",
    "ipxe":       "iPXE Boot Scripts",
    "menu":       "PXELINUX / GRUB Netboot Menus",
    "cmdline":    "Kernel Command Lines",
    "answer":     "Kickstart / Preseed / Autoinstall",
    "fs":         "TFTP Root Filesystem Walk",
    "secrets":    "Secrets & Leftovers",
    "secureboot": "Secure Boot Hints",
    "version":    "Version Information",
    "parser":     "Configuration Hygiene",
}

PRODUCTS: Dict[str, str] = {
    "tftpd-hpa":   "tftpd-hpa (/etc/default/tftpd-hpa)",
    "atftpd":      "atftpd",
    "xinetd":      "xinetd tftp service",
    "inetd":       "inetd.conf tftp line",
    "dnsmasq":     "dnsmasq TFTP / PXE",
    "ipxe":        "iPXE script",
    "pxelinux":    "PXELINUX menu",
    "grub":        "GRUB netboot menu",
    "kickstart":   "Kickstart answer file",
    "preseed":     "Debian preseed",
    "autoinstall": "Subiquity autoinstall / cloud-init",
    "tftproot":    "TFTP root directory",
    "httproot":    "HTTP boot / answer-file root",
}

KIND_ORDER: List[str] = ["tftpd-hpa", "atftpd", "xinetd", "inetd", "dnsmasq", "tftproot",
                         "httproot", "ipxe", "pxelinux", "grub", "kickstart", "preseed", "autoinstall"]

DAEMON_KINDS: Set[str] = {"tftpd-hpa", "atftpd", "xinetd", "inetd", "dnsmasq"}
CONTENT_KINDS: Set[str] = {"ipxe", "pxelinux", "grub", "kickstart", "preseed", "autoinstall"}
ANSWER_KINDS: Set[str] = {"kickstart", "preseed", "autoinstall"}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)

def sev_cap(sev: str, cap: str) -> str:
    """Lower a severity so that it is not above cap."""
    return cap if _SEV_RANK.get(sev, 0) > _SEV_RANK.get(cap, 0) else sev
