

from __future__ import annotations
from .deps import Any, Dict, List, Path, Tuple, re
from .daemons import _redact_url
from .helpers import mask_secret
from .knowledge import _ANSWER_URL_RE, _AUTO_INSTALL_RE, _CMDLINE_CRED_RE, _LSM_OFF_RE, _ROOT_SHELL_RE, _URL_CRED_RE, _URL_RE
from .rules import finding, passed
from .session import Session

# ═══════════════════════════════════════════════════════════════
# KERNEL COMMAND-LINE CHECKS (shared: iPXE / PXELINUX / GRUB)
# ═══════════════════════════════════════════════════════════════

def cmdline_checks(args: str, file: str, line: int, protected: bool, where: str) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    a = " " + args + " "
    for m in _ROOT_SHELL_RE.finditer(a):
        ff.append(finding("OTX-074", file=file, line=line, severity="low" if protected else None,
                          evidence=where + ": " + m.group(1) + (" (menu password-protected)" if protected else "")))
    for m in _ANSWER_URL_RE.finditer(a):
        val = m.group(2)
        low = val.lower()
        if "http://" in low or "ftp://" in low or low.startswith("nfs:") or low.startswith("nfs://"):
            ff.append(finding("OTX-075", file=file, line=line, evidence=where + ": " + m.group(1) + "=" +
                              _redact_url(val)[:90]))
        if "noverifyssl" in low:
            ff.append(finding("OTX-110", file=file, line=line, evidence=where + ": " + m.group(1)))
    if re.search(r"(?:^|\s)inst\.noverifyssl(?=\s|$)", a):
        ff.append(finding("OTX-110", file=file, line=line, evidence=where + ": inst.noverifyssl"))
    for m in _CMDLINE_CRED_RE.finditer(a):
        ff.append(finding("OTX-076", file=file, line=line, evidence=where + ": " + m.group(1) + "=" +
                          mask_secret(m.group(2))))
    if re.search(r"(?:^|\s)(inst\.)?vnc(?=\s|$)", a) and not re.search(r"vncpassword=", a):
        ff.append(finding("OTX-078", file=file, line=line, evidence=where + ": vnc without vncpassword"))
    if re.search(r"(?:^|\s)(inst\.sshd(?:=1)?|sshd=1)(?=\s|$)", a):
        ff.append(finding("OTX-078", file=file, line=line, severity="low",
                          evidence=where + ": installer sshd enabled (check sshpw)"))
    if re.search(r"modules=\S*network-console", a) and "network-console/password" not in a \
            and "authorized_keys_url" not in a:
        ff.append(finding("OTX-078", file=file, line=line, evidence=where + ": network-console without credentials"))
    for m in _LSM_OFF_RE.finditer(a):
        ff.append(finding("OTX-079", file=file, line=line, evidence=where + ": " + m.group(1)))
    for m in _URL_CRED_RE.finditer(a):
        ff.append(finding("OTX-063", file=file, line=line, evidence=where + ": " + _redact_url(m.group(0)) + "…"))
    return ff

def is_auto_install(args: str) -> bool:
    return bool(_AUTO_INSTALL_RE.search(" " + args + " "))

# ═══════════════════════════════════════════════════════════════
# iPXE SCRIPTS
# ═══════════════════════════════════════════════════════════════

_IPXE_FETCH = {"chain", "chainload", "kernel", "initrd", "imgfetch", "module", "imgload", "imgexec", "boot"}

def _ipxe_expand(s: str, vars_: Dict[str, str]) -> str:
    def rep(m: "re.Match[str]") -> str:
        name = m.group(1).split(":")[0]
        return vars_.get(name, m.group(0))
    for _ in range(3):
        s2 = re.sub(r"\$\{([A-Za-z0-9_.:\-/]+)\}", rep, s)
        if s2 == s:
            break
        s = s2
    return s

def audit_ipxe(sess: Session, path: Path, text: str, disp: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    vars_: Dict[str, str] = {}
    fetches = 0
    verified = False
    plain = 0
    https = 0
    for n, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        if not s or s.startswith("#") or s.startswith(":"):
            continue
        for stmt in re.split(r"\s+(?:&&|\|\|)\s+", s):
            toks = stmt.split()
            if not toks:
                continue
            cmd = toks[0].lower()
            if cmd in ("set", "seti") and len(toks) >= 2:
                name = toks[1].split(":")[0]
                val = " ".join(toks[2:])
                vars_[name] = val
                if re.search(r"(^|[-_.])(username|password|reverse-username|reverse-password|passwd|token|secret)$",
                             name, re.I) and val and not val.startswith("${"):
                    ff.append(finding("OTX-062", file=disp, line=n, evidence="set " + name + " " + mask_secret(val)))
                continue
            verified = verified or cmd in ("imgverify", "verify") or (cmd == "imgtrust" and "--permanent" in toks)
            if cmd in ("shell", "imgtrust") and (cmd == "shell" or "--permit" in toks):
                ff.append(finding("OTX-066" if cmd == "shell" else "OTX-065", file=disp, line=n, evidence=stmt[:80]))
            elif cmd in _IPXE_FETCH:
                exp = _ipxe_expand(stmt, vars_)
                rel = [t for t in exp.split()[1:] if not t.startswith("-") and "=" not in t[:12]]
                urls = _URL_RE.findall(rel[0]) if rel else []
                fetches += int(bool(rel))
                for u in urls:
                    lu = u.lower()
                    if lu.startswith(("http://", "ftp://")):
                        plain += 1
                        ff.append(finding("OTX-060", file=disp, line=n, evidence=cmd + " " + _redact_url(u)[:90]))
                    elif lu.startswith("tftp://"):
                        ff.append(finding("OTX-064", file=disp, line=n, evidence=cmd + " " + _redact_url(u)[:90]))
                    elif lu.startswith("https://"):
                        https += 1
                    if _URL_CRED_RE.search(u):
                        ff.append(finding("OTX-063", file=disp, line=n, evidence=_redact_url(u)[:90]))
                if cmd in ("kernel", "chain", "imgexec", "imgload", "boot") and len(exp.split()) > 2:
                    ff.extend(cmdline_checks(" ".join(exp.split()[2:]), disp, n, False, cmd))
    if fetches and not verified:
        ff.append(finding("OTX-061", file=disp, evidence=str(fetches) + " image fetch(es), no imgverify",
                          severity="low" if (https and not plain) else None))
    elif verified:
        ff.append(passed("imgverify / imgtrust in use", disp))
    return ff, {"script": "iPXE", "fetches": fetches, "plaintext": plain, "https": https,
                "imgverify": verified, "variables": len(vars_)}
