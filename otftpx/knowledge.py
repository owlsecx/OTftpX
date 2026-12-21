

from __future__ import annotations
from .deps import Dict, List, Set, Tuple, re

# ═══════════════════════════════════════════════════════════════
# HCL PARSER  (stdlib subset: attributes, labelled blocks, objects,
#              lists, heredocs, #, // and /* */ comments)

# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE
# ═══════════════════════════════════════════════════════════════

_SENSITIVE_ROOTS: Tuple[str, ...] = (
    "/etc", "/root", "/home", "/var", "/usr", "/boot", "/opt", "/srv", "/var/lib", "/var/log", "/proc",
    "/sys", "/dev", "/run", "/bin", "/sbin", "/lib", "/lib64", "/mnt", "/media", "/tmp", "/var/tmp",
    "/var/www", "/var/backups", "/usr/local",
)
_SENSITIVE_PREFIXES: Tuple[str, ...] = ("/etc/", "/root/", "/proc/", "/sys/", "/dev/", "/home/", "/var/log/")

_DEFAULT_TFTP_ROOTS: Tuple[str, ...] = ("/srv/tftp", "/var/lib/tftpboot", "/tftpboot", "/srv/tftpboot",
                                        "/var/tftpboot", "/var/lib/tftp")
_DEFAULT_HTTP_ROOTS: Tuple[str, ...] = ("/var/www/html", "/srv/www", "/var/www/pxe", "/srv/http")

# in.tftpd (tftpd-hpa) option table: long name → (short, takes_argument)
_HPA_OPTS: Dict[str, Tuple[str, bool]] = {
    "ipv4": ("4", False), "ipv6": ("6", False), "listen": ("l", False), "foreground": ("L", False),
    "address": ("a", True), "create": ("c", False), "secure": ("s", False), "user": ("u", True),
    "umask": ("U", True), "permissive": ("p", False), "pidfile": ("P", True), "timeout": ("t", True),
    "retransmit": ("T", True), "map-file": ("m", True), "verbose": ("v", False), "verbosity": ("", True),
    "refuse": ("r", True), "blocksize": ("B", True), "port-range": ("R", True), "version": ("V", False),
    "help": ("h", False),
}
_HPA_SHORT: Dict[str, Tuple[str, bool]] = {v[0]: (k, v[1]) for k, v in _HPA_OPTS.items() if v[0]}
_HPA_ALIASES: Dict[str, str] = {"mapfile": "map-file", "port_range": "port-range"}

_ATFTPD_OPTS: Dict[str, bool] = {
    "daemon": False, "no-fork": False, "port": True, "bind-address": True, "user": True, "group": True,
    "logfile": True, "pidfile": True, "verbose": False, "trace": False, "no-timeout": False, "no-tsize": False,
    "no-blksize": False, "no-windowsize": False, "no-multicast": False, "mcast-port": True, "mcast-addr": True,
    "mcast-ttl": True, "maxthread": True, "no-source-port-checking": False, "mtftp": True, "mtftp-port": True,
    "pcre": True, "pcre-test": True, "tftpd-timeout": True, "retry-timeout": True, "listen-local": False,
    "port-check": False, "prevent-sas": False, "help": False, "version": False,
}

_DNSMASQ_SKIP_PREFIX: Tuple[str, ...] = tuple("""dhcp-range dhcp-host dhcp-option dhcp-lease dhcp-authoritative
dhcp-script dhcp-relay dhcp-mac dhcp-ignore dhcp-generate-names dhcp-sequential-ip dhcp-rapid-commit dhcp-leasefile
server address domain cache-size port no-resolv resolv-file local expand-hosts log- dnssec trust-anchor srv-host
txt-record cname host-record ptr-record no-hosts addn-hosts bogus-priv domain-needed strict-order all-servers
stop-dns-rebind tftp-no-blocksize""".split())

_BOOT_NAME_RE = re.compile(
    r"(\.(0|efi|kpxe|kkpxe|kpxe|pxe|lkrn|c32|ipxe|img|iso|cfg|menu|ks|seed|elf|usb)$|"
    r"^(vmlinuz|vmlinux|linux|initrd|initramfs|bzimage|kernel|pxelinux\.0|lpxelinux\.0|undionly\.kpxe|"
    r"grub\.cfg|default|boot\.ipxe|menu\.ipxe|ldlinux\.c32|user-data|meta-data)([-._].*)?$)", re.I)
_LEFTOVER_RE = re.compile(r"(~|\.bak|\.backup|\.old|\.orig|\.save|\.swp|\.swo|\.rej|\.tmp|\.dpkg-old|\.dpkg-dist|"
                          r"\.rpmsave|\.rpmnew|\.copy|\.prev|#)$|^#.*#$|\.bak\.\d+$", re.I)
_VCS_DIRS: Set[str] = {".git", ".svn", ".hg", ".bzr", "CVS"}
_SENSITIVE_SUBDIRS: Set[str] = {"etc", "root", "home", ".ssh", ".gnupg", "proc", "sys", "shadow", ".aws",
                                ".kube", ".docker", "secrets", "private"}

_PRIVKEY_RE = re.compile(r"-----BEGIN ((?:RSA|DSA|EC|OPENSSH|ENCRYPTED|PGP)? ?PRIVATE KEY(?: BLOCK)?)-----")
_TOKEN_PATTERNS: List[Tuple[str, re.Pattern]] = [
    ("AWS access key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("AWS secret key", re.compile(r"(?i)aws_secret_access_key\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{40})")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Bearer token", re.compile(r"(?i)authorization:\s*bearer\s+([A-Za-z0-9._\-]{20,})")),
    ("generic API key", re.compile(r"(?i)\b(api[_-]?key|api[_-]?token|secret[_-]?key|access[_-]?token|"
                                   r"auth[_-]?token|client[_-]?secret)\b\s*[=:]\s*['\"]?([A-Za-z0-9._\-/+]{16,})")),
]
_SHADOW_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,31}:(\$(1|2[abxy]?|5|6|y|7|gy|md5|apr1)\$[^:]{8,}|"
                        r"[./0-9A-Za-z]{13}):\d*:", re.M)

_URL_RE = re.compile(r"\b((?:https?|ftp|tftp|nfs)://[^\s'\"<>]+)", re.I)
_URL_CRED_RE = re.compile(r"\b(https?|ftp|tftp|iscsi)://([^:/@\s]+):([^@/\s]+)@", re.I)
_PIPE_SH_RE = re.compile(r"\b(curl|wget|fetch)\b[^\n|;]*?\b(https?|ftp)://[^\n|]*\|\s*(?:sudo\s+)?"
                         r"(?:/usr)?(?:/bin/)?(ba|z|da|k)?sh\b", re.I)

_ROOT_SHELL_RE = re.compile(
    r"(?:^|\s)(init=/(?:usr/)?bin/(?:ba|da|z)?sh|init=/(?:usr/)?bin/busybox|init=/sbin/sulogin|rd\.break(?:=\S+)?|"
    r"rd\.shell|single|emergency|systemd\.unit=(?:rescue|emergency)\.target|"
    r"systemd\.debug-shell(?:=1)?)(?=\s|$)")
_ANSWER_URL_RE = re.compile(
    r"(?:^|\s)(inst\.ks|ks|url|preseed/url|auto-install/url|ds|inst\.stage2|inst\.repo|repo|"
    r"cloud-config-url|ignition\.config\.url|autoyast|install|method)=(\S+)", re.I)
_CMDLINE_CRED_RE = re.compile(
    r"(?:^|\s)(rootpw|password|passwd|inst\.vncpassword|vncpassword|inst\.sshpw|"
    r"passwd/root-password|passwd/user-password|network-console/password|netcfg/wireless_wpa)=(\S+)", re.I)
_LSM_OFF_RE = re.compile(r"(?:^|\s)(selinux=0|enforcing=0|apparmor=0|security=none|lockdown=none|"
                         r"module\.sig_enforce=0|ima_appraise=off|mitigations=off)(?=\s|$)")
_AUTO_INSTALL_RE = re.compile(r"(?:^|\s)(inst\.ks=|ks=|auto=true|auto\s|autoinstall|preseed/url=|url=\S+preseed|"
                              r"priority=critical|ds=nocloud|autoyast=|inst\.ks\.sendmac)", re.I)
