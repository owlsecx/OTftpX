

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Set, Tuple, re
from .daemons import _redact_url
from .helpers import hash_kind, hash_label, mask_secret, shell_split, strip_comment
from .knowledge import _PIPE_SH_RE, _URL_CRED_RE
from .rules import finding, passed
from .session import Session

# ═══════════════════════════════════════════════════════════════
# ANSWER FILES — KICKSTART / PRESEED / AUTOINSTALL
# ═══════════════════════════════════════════════════════════════

def _pipe_checks(text: str, disp: str) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for m in _PIPE_SH_RE.finditer(text):
        ln = text.count("\n", 0, m.start()) + 1
        if m.group(2).lower() not in ("http", "ftp"):
            continue
        ff.append(finding("OTX-112", file=disp, line=ln, evidence=_redact_url(m.group(0))[:100]))
    for m in re.finditer(r"(--nogpgcheck|gpgcheck\s*=\s*0|--no-gpg-checks|AllowUnauthenticated\s+\"?true|"
                         r"--allow-unauthenticated|trusted=yes)", text):
        ln = text.count("\n", 0, m.start()) + 1
        ff.append(finding("OTX-115", file=disp, line=ln, evidence=m.group(1)))
    return ff

def _ks_opt(toks: List[str], name: str) -> Optional[str]:
    for i, t in enumerate(toks):
        if t == name and i + 1 < len(toks):
            return toks[i + 1]
        if t.startswith(name + "="):
            return t.split("=", 1)[1]
    return None

def _ks_cred(ff: List[Dict[str, Any]], disp: str, n: int, flags: Set[str], val: str, plain_rule: str,
             what: str) -> None:
    """Kickstart credential: plaintext unless --iscrypted; weak hashes → OTX-102."""
    if "--iscrypted" not in flags or "--plaintext" in flags:
        ff.append(finding(plain_rule, file=disp, line=n, evidence=what + " " + mask_secret(val)))
    elif hash_kind(val)[1]:
        ff.append(finding("OTX-102", file=disp, line=n, evidence=what + " --iscrypted " + hash_label(val)))
    else:
        ff.append(passed(what + " --iscrypted " + hash_kind(val)[0], disp, n))

def audit_kickstart(sess: Session, path: Path, text: str, disp: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    in_section = False
    creds = 0
    for n, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if s.startswith("%"):
            in_section = s.split()[0].lower() != "%end"
            continue
        toks = shell_split(s) if s and not s.startswith("#") and not in_section else []
        if not toks:
            continue
        cmd = toks[0].lower()
        flags = set(t.split("=")[0] for t in toks[1:] if t.startswith("--"))
        pos = [t for t in toks[1:] if not t.startswith("--")]
        pw = _ks_opt(toks, "--password")
        if cmd == "rootpw":
            creds += 1
            if "--lock" in flags and not pos:
                ff.append(passed("rootpw --lock", disp, n))
            elif "--plaintext" in flags:
                ff.append(finding("OTX-100", file=disp, line=n, evidence="rootpw --plaintext " + mask_secret(pos[0] if pos else "")))
            else:
                _ks_cred(ff, disp, n, flags, pos[0] if pos else "", "OTX-101", "rootpw")
        elif cmd == "user" and pw is not None:
            creds += 1
            _ks_cred(ff, disp, n, flags, pw, "OTX-104", "user " + (_ks_opt(toks, "--name") or "?") + " --password")
        elif cmd == "sshpw":
            creds += 1
            _ks_cred(ff, disp, n, flags, pos[0] if pos else "", "OTX-105", "sshpw")
        elif cmd == "bootloader":
            if pw is None:
                ff.append(finding("OTX-111", file=disp, line=n, evidence="bootloader without --password"))
            elif "--iscrypted" not in flags and not pw.startswith("grub.pbkdf2."):
                creds += 1
                ff.append(finding("OTX-111", file=disp, line=n, severity="medium",
                                  evidence="bootloader --password=" + mask_secret(pw)))
        elif cmd in ("selinux", "firewall") and "--disabled" in flags:
            ff.append(finding("OTX-107" if cmd == "selinux" else "OTX-108", file=disp, line=n, evidence=s[:60]))
        elif cmd in ("url", "repo", "liveimg", "ostreesetup"):
            u = _ks_opt(toks, "--url") or _ks_opt(toks, "--mirrorlist") or _ks_opt(toks, "--baseurl") or ""
            if u.lower().startswith(("http://", "ftp://")):
                ff.append(finding("OTX-109", file=disp, line=n, evidence=cmd + " " + _redact_url(u)[:80]))
            if "--noverifyssl" in flags:
                ff.append(finding("OTX-110", file=disp, line=n, evidence=cmd + " --noverifyssl"))
            if _URL_CRED_RE.search(u):
                ff.append(finding("OTX-063", file=disp, line=n, evidence=_redact_url(u)[:80]))
        elif cmd in ("auth", "authconfig") and ("--enablemd5" in flags or (_ks_opt(toks, "--passalgo") or "") == "md5"):
            ff.append(finding("OTX-114", file=disp, line=n, evidence=s[:60]))
    ff.extend(_pipe_checks(text, disp))
    return ff, {"answer": "kickstart", "credentials": creds}

_PRESEED_RE = re.compile(r"^\s*(\S+)\s+(\S+)\s+(\S+)\s*(.*?)\s*$")

_PRESEED_RULES: Dict[str, Tuple[str, str]] = {   # question → (rule, mode: plain | hash | true | proto)
    "passwd/root-password": ("OTX-120", "plain"), "passwd/root-password-again": ("OTX-120", "plain"),
    "passwd/root-password-crypted": ("OTX-121", "hash"), "passwd/user-password": ("OTX-122", "plain"),
    "passwd/user-password-again": ("OTX-122", "plain"), "passwd/user-password-crypted": ("OTX-123", "hash"),
    "debian-installer/allow_unauthenticated": ("OTX-124", "true"),
    "debian-installer/allow_unauthenticated_ssl": ("OTX-110", "true"),
    "network-console/password": ("OTX-127", "plain"), "network-console/password-again": ("OTX-127", "plain"),
    "grub-installer/password": ("OTX-128", "plain"), "grub-installer/password-again": ("OTX-128", "plain"),
    "mirror/protocol": ("OTX-109", "proto"),
}

def audit_preseed(sess: Session, path: Path, text: str, disp: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    joined: List[Tuple[str, int]] = []
    buf, start = "", 0
    for n, raw in enumerate(text.splitlines(), 1):
        if raw.lstrip().startswith("#") and not buf:
            continue
        start = n if not buf else start
        if raw.rstrip().endswith("\\"):
            buf += raw.rstrip()[:-1] + " "
            continue
        joined.append((buf + raw, start))
        buf = ""
    creds = 0
    summary: Dict[str, Any] = {"answer": "preseed"}
    for s, n in joined:
        m = _PRESEED_RE.match(s)
        if not m or not m.group(4):
            continue
        q, val = m.group(2), m.group(4)
        if q.startswith("apt-setup/") and q.endswith("/repository") and "http://" in val:
            ff.append(finding("OTX-109", file=disp, line=n, evidence=q + " " + _redact_url(val)[:70]))
        rid, mode = _PRESEED_RULES.get(q, ("", ""))
        if mode == "plain":
            creds += 1
            ff.append(finding(rid, file=disp, line=n, evidence=q + " " + mask_secret(val)))
        elif mode == "hash":
            creds += 1
            kind, weak = hash_kind(val)
            summary[q.split("/")[1].split("-")[0]] = kind
            if weak:
                ff.append(finding(rid, file=disp, line=n, evidence=q + " " + hash_label(val)))
        elif (mode == "true" and val.lower() == "true") or (mode == "proto" and val.lower() in ("http", "ftp")):
            ff.append(finding(rid, file=disp, line=n, evidence=q + " " + val))
    ff.extend(_pipe_checks(text, disp))
    summary["credentials"] = creds
    return ff, summary

def yaml_items(text: str) -> List[Tuple[Tuple[str, ...], str, int]]:
    """Very small YAML walker → [(path, scalar value, line)]. Lists appear as '[]' path elements."""
    out: List[Tuple[Tuple[str, ...], str, int]] = []
    stack: List[Tuple[int, str]] = []
    block_indent = -1
    for n, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#") or raw.strip() in ("---", "..."):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if block_indent >= 0:
            if indent > block_indent:
                continue
            block_indent = -1
        s = strip_comment(raw.strip())
        while stack and stack[-1][0] >= indent:
            stack.pop()
        while s.startswith("- ") or s == "-":
            stack.append((indent, "[]"))
            indent += 2
            s = s[2:].lstrip() if len(s) > 1 else ""
        if not s:
            continue
        m = re.match(r"""^(['"]?)([^:'"]+)\1\s*:(?:\s+(.*))?$""", s)
        if m and not s.startswith(("http:", "https:")):
            key, val = m.group(2).strip(), (m.group(3) or "").strip()
            path = tuple(k for _i, k in stack) + (key,)
            if val in ("|", ">", "|-", ">-", "|+", ">+"):
                block_indent = indent
                val = ""
            out.append((path, val.strip("'\""), n))
            stack.append((indent, key))
        else:
            out.append((tuple(k for _i, k in stack), s.strip("'\""), n))
    return out

def audit_autoinstall(sess: Session, path: Path, text: str, disp: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    items = yaml_items(text)
    creds = 0
    has_keys = False
    summary: Dict[str, Any] = {"answer": "autoinstall/cloud-init"}
    for p, v, n in items:
        tail2, key = p[-2:], (p[-1] if p else "")
        if key in ("authorized-keys", "ssh_authorized_keys", "ssh-authorized-keys") or \
                (len(p) >= 2 and p[-2] in ("authorized-keys", "ssh_authorized_keys")):
            has_keys = True
        if tail2 == ("identity", "password") and v:
            creds += 1
            kind, weak = hash_kind(v)
            summary["identity"] = kind
            if weak:
                ff.append(finding("OTX-130", file=disp, line=n, evidence="identity.password " + hash_label(v),
                                  severity="critical" if kind == "plaintext" else None))
        elif key in ("passwd", "hashed_passwd") and "users" in p and v:
            creds += 1
            kind, weak = hash_kind(v)
            if weak:
                ff.append(finding("OTX-130", file=disp, line=n, evidence="users[]." + key + " " + hash_label(v)))
        elif key == "plain_text_passwd" and v:
            creds += 1
            ff.append(finding("OTX-132", file=disp, line=n, evidence="plain_text_passwd " + mask_secret(v)))
        elif "chpasswd" in p and ("list" in p or "users" in p) and v and (key == "password" or
                                                                         (":" in v and key in ("list", "[]"))):
            u, pw = ("password", v) if key == "password" else tuple(v.split(":", 1))
            creds += 1
            kind, weak = hash_kind(pw, expect_hash=False)
            if kind == "plaintext" and pw.upper() not in ("RANDOM", "R"):
                ff.append(finding("OTX-132", file=disp, line=n, evidence="chpasswd " + u + ":" + mask_secret(pw)))
            elif weak and kind != "plaintext":
                ff.append(finding("OTX-130", file=disp, line=n, evidence="chpasswd " + u + " " + hash_label(pw)))
        elif tail2 == ("ssh", "allow-pw") and v.lower() in ("true", "yes"):
            ff.append(finding("OTX-131", file=disp, line=n, evidence="ssh.allow-pw: " + v))
        elif key == "ssh_pwauth" and v.lower() in ("true", "yes", "1"):
            ff.append(finding("OTX-133", file=disp, line=n, evidence="ssh_pwauth: " + v))
        elif key in ("allow_unauthenticated", "allow-unauthenticated") and v.lower() == "true":
            ff.append(finding("OTX-115", file=disp, line=n, evidence=key + ": " + v))
        elif key in ("uri", "primary", "url") and v.lower().startswith(("http://", "ftp://")) and "apt" in p:
            ff.append(finding("OTX-109", file=disp, line=n, evidence="apt " + _redact_url(v)[:70]))
        if re.search(r"(?:^|\s)(selinux|apparmor)=0", v):
            ff.append(finding("OTX-079", file=disp, line=n, evidence=v[:60]))
        if re.search(r"\bufw\s+disable\b|systemctl\s+(disable|stop|mask)\s+(--now\s+)?(firewalld|ufw|nftables)", v):
            ff.append(finding("OTX-108", file=disp, line=n, evidence=v[:60]))
    ff.extend(_pipe_checks(text, disp))
    summary["credentials"] = creds
    summary["ssh keys"] = has_keys
    return ff, summary

def answer_credential_count(summary: Dict[str, Any]) -> int:
    try:
        return int(summary.get("credentials", 0))
    except (TypeError, ValueError):
        return 0
