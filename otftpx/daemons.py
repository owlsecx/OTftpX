

from __future__ import annotations
from .presence import path_is_file
from .deps import Any, Dict, List, Optional, Path, Tuple, re
from .finding_model import sev_cap
from .helpers import _WAN_IFACE_RE, host_scope, mask_secret, norm_root, parse_shell_vars, read_text, shell_split, strip_comment
from .knowledge import _DNSMASQ_SKIP_PREFIX, _URL_CRED_RE
from .rules import finding, passed
from .session import Session, _apply_cap, analyze_atftpd, analyze_hpa, check_root_value

# ═══════════════════════════════════════════════════════════════
# DAEMON CONFIG AUDITORS
# ═══════════════════════════════════════════════════════════════

def audit_tftpd_hpa(sess: Session, path: Path, text: str, disp: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    v = parse_shell_vars(text)
    ff: List[Dict[str, Any]] = []
    cap = None
    run = v.get("RUN_DAEMON", ("yes", 0))[0].lower()
    if run in ("no", "false", "0"):
        cap = "low"
        ff.append(finding("OTX-194", file=disp, line=v["RUN_DAEMON"][1], evidence='RUN_DAEMON="' + run + '"'))
    directory, dline = v.get("TFTP_DIRECTORY", ("/srv/tftp", 0))
    options, oline = v.get("TFTP_OPTIONS", ("", 0))
    address, aline = v.get("TFTP_ADDRESS", (":69", 0))
    user, uline = v.get("TFTP_USERNAME", ("tftp", 0))
    toks = shell_split(options) + ["--"] + shell_split(directory)
    if "TFTP_OPTIONS" not in v:
        oline = dline
    f2, summ = analyze_hpa(sess, toks, disp, oline or dline, "TFTP_OPTIONS", address=address,
                           user=user, standalone=True, cap=cap)
    for f in f2:
        if f["rule"] in ("OTX-001", "OTX-002") and dline:
            f["line"] = dline
        if f["rule"] in ("OTX-007", "OTX-008") and aline:
            f["line"] = aline
        if f["rule"] == "OTX-006" and uline and "TFTP_USERNAME" in v:
            f["line"] = uline
    ff.extend(f2)
    wr, ev = sess.wrappers()
    if not wr:
        ff.append(finding("OTX-039", file=disp, evidence=ev, severity=sev_cap("low", cap) if cap else None))
    else:
        ff.append(passed("tcp_wrappers restrict in.tftpd (" + ev + ")", disp))
    return ff, summ

def audit_atftpd(sess: Session, path: Path, text: str, disp: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    v = parse_shell_vars(text)
    ff: List[Dict[str, Any]] = []
    cap = "low" if v.get("USE_INETD", ("false", 0))[0].lower() in ("true", "yes", "1") else None
    opts, oline = v.get("OPTIONS", ("/srv/tftp", 0))
    f2, summ = analyze_atftpd(sess, shell_split(opts), disp, oline, "OPTIONS", cap=cap)
    ff.extend(f2)
    return ff, summ

def parse_xinetd(text: str) -> List[Dict[str, Any]]:
    """Return blocks: {"name", "line", "attrs": {key: (op, value, line)}} (handles '{' on its own line, +=)."""
    blocks: List[Dict[str, Any]] = []
    cur: Optional[Dict[str, Any]] = None
    for n, raw in enumerate(text.splitlines(), 1):
        s = strip_comment(raw).strip()
        m = re.match(r"^(service|defaults)\b\s*([^\s{]*)", s)
        if m and cur is None:
            cur = {"name": (m.group(1) + " " + m.group(2)).strip(), "line": n, "attrs": {}}
        elif s.startswith("}") and cur is not None:
            blocks.append(cur)
            cur = None
        elif cur is not None:
            m2 = re.match(r"^([A-Za-z_]+)\s*([+-]?=)\s*(.*)$", s)
            if m2:
                k, op, val = m2.group(1).lower(), m2.group(2), m2.group(3).strip()
                if op == "+=" and k in cur["attrs"]:
                    val = cur["attrs"][k][1] + " " + val
                cur["attrs"][k] = (op, val, n)
    return blocks + ([cur] if cur is not None else [])

def audit_xinetd(sess: Session, path: Path, text: str, disp: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    blocks = parse_xinetd(text)
    dpath = sess.ctx.real("/etc/xinetd.conf")
    if path_is_file(dpath) and dpath.resolve() != path.resolve():
        blocks = parse_xinetd(read_text(dpath)) + blocks
    defaults_only_from = next((b["attrs"]["only_from"][1] for b in reversed(blocks)
                               if b["name"].startswith("defaults") and "only_from" in b["attrs"]), "")
    summary: Dict[str, Any] = {}
    for b in blocks:
        a = b["attrs"]
        server = a.get("server", ("", "", 0))[1]
        if not (b["name"].startswith("service") and ("tftp" in b["name"] or "tftpd" in server)):
            continue
        ln = b["line"]
        disabled = a.get("disable", ("", "no", 0))[1].lower() == "yes"
        cap = "low" if disabled else None
        ff.append(finding("OTX-194" if disabled else "OTX-030", file=disp, line=a.get("disable", ("", "", ln))[2],
                          evidence="disable = " + ("yes" if disabled else "no")))
        args = a.get("server_args", ("", "", ln))
        bind = a.get("bind", a.get("interface", ("", "", 0)))[1]
        if "atftpd" in server:
            f2, summary = analyze_atftpd(sess, shell_split(args[1]), disp, args[2], "server_args", address=bind or None)
        else:
            f2, summary = analyze_hpa(sess, shell_split(args[1]), disp, args[2], "server_args",
                                      address=bind or None, standalone=False)
            if not bind:
                f2.append(finding("OTX-007", file=disp, line=ln, evidence="no bind / interface attribute"))
        if not disabled and any(f["rule"] in ("OTX-003", "OTX-005", "OTX-009") for f in f2):
            f2.append(finding("OTX-033", file=disp, line=args[2], evidence="server_args = " + args[1][:80]))
        of = a.get("only_from", ("", "", 0))
        eff = of[1] or defaults_only_from
        if not eff:
            f2.append(finding("OTX-031", file=disp, line=ln, evidence="only_from absent"))
        elif any(x in ("0.0.0.0", "0.0.0.0/0", "::/0", "0/0", "*") for x in eff.split()):
            f2.append(finding("OTX-032", file=disp, line=of[2] or ln, evidence="only_from = " + eff))
        else:
            f2.append(passed("only_from = " + eff, disp, of[2]))
        if not any(k in a for k in ("instances", "per_source", "cps")):
            f2.append(finding("OTX-034", file=disp, line=ln, evidence="no instances / per_source / cps"))
        lof = a.get("log_on_failure", ("", "HOST", 0))
        if "HOST" not in lof[1].upper():
            f2.append(finding("OTX-035", file=disp, line=lof[2], evidence="log_on_failure = " + lof[1]))
        _apply_cap(f2, cap)
        ff.extend(f2)
        summary.update({"xinetd": "disabled" if disabled else "enabled", "only_from": eff or "-", "server": server})
    if not summary:
        ff.append(finding("OTX-190", file=disp, evidence="no tftp service block found"))
    return ff, summary

def audit_inetd(sess: Session, path: Path, text: str, disp: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    summary: Dict[str, Any] = {}
    for n, raw in enumerate(text.splitlines(), 1):
        s = raw.strip()
        disabled = False
        if s.startswith("#<off>#"):
            disabled, s = True, s[7:].strip()
        elif s.startswith("#"):
            continue
        parts = s.split()
        if len(parts) < 6 or not (parts[0] in ("tftp", "69") or "tftpd" in s):
            continue
        if disabled:
            ff.append(finding("OTX-194", file=disp, line=n, evidence="#<off># tftp entry"))
        svc, user, server = parts[0], parts[4], parts[5]
        argv = parts[6:]
        uses_tcpd = server.endswith("tcpd")
        if uses_tcpd and argv:
            server, argv = argv[0], argv[1:]
        if argv and Path(argv[0]).name in (Path(server).name, "in.tftpd", "tftpd", "atftpd"):
            argv = argv[1:]
        if "atftpd" in server:
            f2, summary = analyze_atftpd(sess, argv, disp, n, "inetd.conf")
            f2 = [f for f in f2 if f["rule"] != "OTX-007"]
        else:
            f2, summary = analyze_hpa(sess, argv, disp, n, "inetd.conf", standalone=False)
        if user.split(".")[0] != "root" and "atftpd" not in server and any(a in ("-s", "--secure") for a in argv):
            f2.append(finding("OTX-193", file=disp, line=n, severity="info",
                              evidence="--secure requires starting as root (inetd user " + user + ")"))
        if not uses_tcpd and not sess.wrappers()[0]:
            f2.append(finding("OTX-040", file=disp, line=n, evidence=svc + " → " + server + " (no tcpd)"))
        f2.append(finding("OTX-007", file=disp, line=n, evidence="inetd binds all interfaces"))
        _apply_cap(f2, "low" if disabled else None)
        ff.extend(f2)
        summary["inetd"] = ("disabled" if disabled else "enabled") + (", tcpd" if uses_tcpd else "")
    if not summary:
        ff.append(finding("OTX-190", file=disp, evidence="no tftp line in inetd.conf"))
    return ff, summary

def parse_dnsmasq(texts: List[Tuple[str, str]]) -> List[Tuple[str, str, str, int]]:
    """[(display, text)] → [(key, value, file, line)]."""
    out: List[Tuple[str, str, str, int]] = []
    for disp, text in texts:
        for n, raw in enumerate(text.splitlines(), 1):
            s = strip_comment(raw).strip()
            if not s:
                continue
            k, _, v = s.partition("=")
            out.append((k.strip().lower(), v.strip(), disp, n))
    return out

def audit_dnsmasq(sess: Session, paths: List[Path], texts: List[Tuple[str, str]], disp: str
                  ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    kv = parse_dnsmasq(texts)
    first: Dict[str, Tuple[str, str, int]] = {}
    for k, v, f, n in reversed(kv):
        first[k] = (v, f, n)
    skipped = sorted({k for k, _v, _f, _n in kv if k.startswith(_DNSMASQ_SKIP_PREFIX)})
    if skipped:
        ff.append(finding("OTX-195", file=disp, evidence=", ".join(skipped[:8]) + (" …" if len(skipped) > 8 else "")))
    tftp_on = "enable-tftp" in first
    root_entries = [(v.split(",")[0], f, n) for k, v, f, n in kv if k == "tftp-root"]
    user = first.get("user", ("dnsmasq", disp, 0))
    as_root = user[0] in ("root", "0")
    if tftp_on:
        ev, ef, en = first["enable-tftp"]
        if not root_entries:
            ff.append(finding("OTX-051", file=ef, line=en, evidence="enable-tftp" + ("=" + ev if ev else "") +
                              ", no tftp-root"))
        for r, f, n in root_entries:
            ff.extend(check_root_value(r, f, n, "tftp-root"))
            sess.add_root(norm_root(r), True, "tftproot", "dnsmasq")
        if "tftp-secure" not in first:
            ff.append(finding("OTX-050", file=ef, line=en, evidence="enable-tftp without tftp-secure"))
        elif as_root:
            ff.append(finding("OTX-050", file=first["tftp-secure"][1], line=first["tftp-secure"][2],
                              severity="medium", evidence="tftp-secure has no effect when dnsmasq runs as root"))
        else:
            ff.append(passed("tftp-secure", first["tftp-secure"][1], first["tftp-secure"][2]))
        ifaces = [v for k, v, f, n in kv if k == "interface"]
        laddrs = [v for k, v, f, n in kv if k == "listen-address"]
        tftp_if = [x for x in ev.split(",") if x] if ev else []
        if not ifaces and not laddrs and not tftp_if:
            ff.append(finding("OTX-052", file=ef, line=en, evidence="enable-tftp with no interface / listen-address"))
        for x in ifaces + tftp_if:
            for name in x.split(","):
                if _WAN_IFACE_RE.match(name.strip()):
                    ff.append(finding("OTX-008", file=ef, line=en, evidence="interface " + name.strip()))
        for x in laddrs:
            for a in x.split(","):
                sc = host_scope(a.strip())
                if sc == "public":
                    ff.append(finding("OTX-008", file=ef, line=en, evidence="listen-address " + a.strip()))
                elif sc == "any":
                    ff.append(finding("OTX-007", file=ef, line=en, evidence="listen-address " + a.strip()))
    if as_root:
        ff.append(finding("OTX-006", file=user[1], line=user[2], evidence="user=" + user[0]))
    boots = 0
    for k, v, f, n in kv:
        if k not in ("dhcp-boot", "pxe-service"):
            continue
        boots += 1
        fields = [x.strip() for x in v.split(",") if not x.strip().startswith(("tag:", "net:"))]
        for x in fields:
            if re.match(r"^(http|ftp)://", x, re.I):
                ff.append(finding("OTX-055", file=f, line=n, evidence=k + "=" + _redact_url(x)))
            mc = _URL_CRED_RE.search(x)
            if mc:
                ff.append(finding("OTX-063", file=f, line=n, evidence=k + ": " + _redact_url(x)))
            hostpart = re.sub(r"^\w+://", "", x).split("/")[0].split(":")[0]
            if host_scope(hostpart) == "public":
                ff.append(finding("OTX-056", file=f, line=n, evidence=k + " server " + hostpart))
    return ff, {"daemon": "dnsmasq", "enable-tftp": tftp_on,
                "tftp-root": ", ".join(r for r, _f, _n in root_entries) or "-",
                "tftp-secure": "tftp-secure" in first, "user": user[0], "boot entries": boots}

def _redact_url(u: str) -> str:
    return _URL_CRED_RE.sub(lambda m: m.group(1) + "://" + m.group(2) + ":" + mask_secret(m.group(3)) + "@", u)
