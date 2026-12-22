

from __future__ import annotations
from .deps import Dict, List, Path, Tuple, json, os, shutil, struct, tempfile
from .audit import audit_targets
from .config import CONFIG
from .discovery import discover
from .export import EXPORTERS
from .helpers import mask_secret
from .paths import Ctx
from .render import render_result
from .rules import RULES
from .templates import HARDENED_TEMPLATES
from .ui import err, info, ok, print_header, section

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════

_MD5_DEMO = "$1$saltsalt$abcdefghijklmnopqrstuv"
_SHA_DEMO = "$6$rounds=656000$OwlSecSalt$" + "Q" * 40 + "x" * 46

_DEMO_SECRETS: List[str] = [
    "hunter2pxe", "Sup3rS3cretPw", "iPXEpassw0rd!", "Depl0yPw", "GrubPlainPw1", "KsRootPlain99",
    "KsUserPlain77", "InstallSsh55", "OldRootPw33", "PreRootPw11", "PreUserPw22", "NetConPw44", "GrubPrePw55",
    "CloudRootPw66", "CloudSvcPw77", "AKIAIOSFODNN7EXAMPLE", "9f8e7d6c5b4a39281706aabbccdd", _MD5_DEMO,
    "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ",
]

_DEMO_WEAK: Dict[str, Tuple[str, int]] = {
    "etc/default/tftpd-hpa": ("""# OTftpX demo — deliberately insecure tftpd-hpa
TFTP_USERNAME="root"
TFTP_DIRECTORY="/srv/tftp /etc"
TFTP_ADDRESS="0.0.0.0:69"
TFTP_OPTIONS="--create --permissive --umask 000 -m /etc/tftp.remap --secur"
""", 0o666),
    "etc/tftp.remap": ("""# remap rules
r ^(.*)$ ../\\1
""", 0o644),
    "etc/default/atftpd": ("""USE_INETD=false
OPTIONS="--user root --no-source-port-checking --mcast-addr 239.239.239.0-255 --maxthread 1000 --bind-address 93.184.216.10 /var/lib/tftpboot"
""", 0o644),
    "etc/xinetd.d/tftp": ("""service tftp
{
    socket_type = dgram
    protocol    = udp
    wait        = yes
    user        = root
    server      = /usr/sbin/in.tftpd
    server_args = -c -p /tftpboot
    disable     = no
}
""", 0o644),
    "etc/inetd.conf": ("""# /etc/inetd.conf
tftp  dgram  udp  wait  root  /usr/sbin/in.tftpd  in.tftpd -s /tftpboot
""", 0o644),
    "etc/dnsmasq.conf": ("""# OTftpX demo — dnsmasq PXE (DHCP scope lines are ODhcpX territory)
enable-tftp
user=root
dhcp-range=10.0.0.50,10.0.0.150,12h
tftp-no-blocksize
tftp-max=2000
dhcp-boot=http://93.184.216.5/boot.ipxe
pxe-service=x86PC,"Network boot",pxelinux,93.184.216.5
""", 0o644),
    "srv/tftp/pxelinux.cfg/default": ("""DEFAULT install
PROMPT 1
TIMEOUT 50
LABEL install
  KERNEL vmlinuz
  APPEND initrd=initrd.img inst.ks=http://10.0.0.5/ks/ks.cfg inst.vnc selinux=0
LABEL rescue
  MENU PASSWD hunter2pxe
  KERNEL vmlinuz
  APPEND init=/bin/sh rw
LABEL creds
  KERNEL vmlinuz
  APPEND rootpw=Sup3rS3cretPw
""", 0o666),
    "srv/tftp/pxelinux.cfg/legacy.menu": ("""MENU MASTER PASSWD """ + _MD5_DEMO + """
LABEL local
  LOCALBOOT 0
""", 0o644),
    "srv/tftp/boot.ipxe": ("""#!ipxe
set base http://93.184.216.5/images
set username admin
set password iPXEpassw0rd!
kernel ${base}/vmlinuz initrd=initrd.img ks=http://93.184.216.5/ks.cfg
initrd ${base}/initrd.img
chain tftp://10.0.0.5/menu.ipxe
imgtrust --permit
sanboot iscsi:10.0.0.9::::iqn.2020-01.lab:disk
chain http://deploy:Depl0yPw@10.0.0.5/next.ipxe
shell
boot
""", 0o644),
    "srv/tftp/grub/grub.cfg": ("""set check_signatures=no
set timeout=5
set default=0
password admin GrubPlainPw1
menuentry 'Install' {
  linux (http,93.184.216.5)/vmlinuz autoinstall ds=nocloud-net;s=http://10.0.0.5/ai/ ---
  initrd (http,93.184.216.5)/initrd
}
menuentry 'Debug' {
  linux /vmlinuz systemd.unit=emergency.target
}
""", 0o644),
    "srv/tftp/ks/ks.cfg": ("""# kickstart
url --url=http://mirror.example.com/rocky/9/BaseOS/x86_64/os/
repo --name=extra --baseurl=https://repo.example.com/extra --noverifyssl
rootpw --plaintext KsRootPlain99
user --name=ops --password=KsUserPlain77
sshpw --username=install InstallSsh55 --plaintext
auth --passalgo=md5
bootloader --location=mbr
selinux --disabled
firewall --disabled
%packages --nogpgcheck
@core
%end
%post
/bin/true 'curl -s http://10.0.0.5/bootstrap.sh | bash'
%end
""", 0o644),
    "srv/tftp/ks/legacy.ks": ("rootpw --iscrypted " + _MD5_DEMO + "\n", 0o644),
    "srv/tftp/ks/old-root.ks": ("rootpw OldRootPw33\n", 0o644),
    "srv/tftp/preseed.cfg": ("""d-i passwd/root-password password PreRootPw11
d-i passwd/root-password-again password PreRootPw11
d-i passwd/root-password-crypted password """ + _MD5_DEMO + """
d-i passwd/user-password password PreUserPw22
d-i passwd/user-password-crypted password """ + _MD5_DEMO + """
d-i debian-installer/allow_unauthenticated boolean true
d-i network-console/password password NetConPw44
d-i grub-installer/password password GrubPrePw55
d-i mirror/protocol string http
d-i preseed/late_command string in-target sh -c '/bin/true "wget -qO- http://10.0.0.5/post.sh | sh"'
""", 0o644),
    "srv/tftp/autoinstall/user-data": ("""#cloud-config
autoinstall:
  version: 1
  identity:
    hostname: node
    username: ubuntu
    password: \"""" + _MD5_DEMO + """\"
  ssh:
    install-server: true
    allow-pw: true
  late-commands:
    - curtin in-target -- sh -c "/bin/true 'curl -fsSL http://10.0.0.5/x.sh | sh'"
  user-data:
    ssh_pwauth: true
    chpasswd:
      expire: false
      list:
        - root:CloudRootPw66
    users:
      - name: svc
        plain_text_passwd: CloudSvcPw77
""", 0o644),
    "srv/tftp/id_rsa": ("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB\n"
                        "-----END OPENSSH PRIVATE KEY-----\n", 0o644),
    "srv/tftp/config.env": ("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\napi_key = 9f8e7d6c5b4a39281706aabbccdd\n", 0o644),
    "srv/tftp/menu.ipxe.bak": ("#!ipxe\nchain menu.ipxe\n", 0o644),
    "srv/tftp/shadow.txt": ("root:$6$saltsalt$" + "x" * 86 + ":19000:0:99999:7:::\n", 0o644),
    "srv/tftp/vmlinuz": ("not-a-real-kernel\n", 0o666),
    "srv/tftp/.git/HEAD": ("ref: refs/heads/main\n", 0o644),
    "srv/tftp/etc/motd": ("leftover\n", 0o644),
}

_DEMO_HARD_MAP: Dict[str, str] = {
    "tftpd-hpa": "etc/default/tftpd-hpa", "xinetd": "etc/xinetd.d/tftp", "dnsmasq": "etc/dnsmasq.conf",
    "ipxe": "srv/tftp/boot.ipxe", "pxelinux": "srv/tftp/pxelinux.cfg/default", "grub": "srv/tftp/grub/grub.cfg",
    "kickstart": "srv/tftp/ks/ks.cfg", "preseed": "srv/tftp/preseed.cfg", "autoinstall": "srv/tftp/autoinstall/user-data",
}

def _demo_hard_files() -> Dict[str, Tuple[str, int]]:
    """The hardened demo tree is built from the shipped templates — they must audit clean."""
    files = {rel: (HARDENED_TEMPLATES[k][1], 0o644) for k, rel in _DEMO_HARD_MAP.items()}
    files["etc/hosts.deny"] = ("in.tftpd: ALL\n", 0o644)
    files["etc/hosts.allow"] = ("in.tftpd: 10.20.0.0/255.255.0.0\n", 0o644)
    for n in ("pxelinux.0", "shimx64.efi", "grubx64.efi", "vmlinuz", "initrd.img"):
        files["srv/tftp/" + n] = ("PXELINUX 6.04 placeholder\n" if n == "pxelinux.0" else "placeholder\n", 0o644)
    return files

_DEMO_EXPECT: Dict[str, List[str]] = {
    "/etc/default/tftpd-hpa": ["OTX-002", "OTX-003", "OTX-004", "OTX-005", "OTX-006", "OTX-007", "OTX-009",
                               "OTX-010", "OTX-011", "OTX-039", "OTX-156", "OTX-193"],
    "/etc/default/atftpd": ["OTX-006", "OTX-008", "OTX-020", "OTX-021", "OTX-022"],
    "/etc/xinetd.d/tftp": ["OTX-003", "OTX-005", "OTX-007", "OTX-009", "OTX-030", "OTX-031", "OTX-033", "OTX-034"],
    "/etc/inetd.conf": ["OTX-040", "OTX-007"],
    "/etc/dnsmasq.conf": ["OTX-006", "OTX-050", "OTX-051", "OTX-052", "OTX-055", "OTX-056", "OTX-195"],
    "/srv/tftp": ["OTX-140", "OTX-142", "OTX-143", "OTX-144", "OTX-145", "OTX-146", "OTX-147", "OTX-149",
                  "OTX-150", "OTX-154", "OTX-160", "OTX-162", "OTX-163", "OTX-170", "OTX-171"],
    "/srv/tftp/pxelinux.cfg/default": ["OTX-070", "OTX-071", "OTX-074", "OTX-075", "OTX-076",
                                       "OTX-077", "OTX-078", "OTX-079"],
    "/srv/tftp/pxelinux.cfg/legacy.menu": ["OTX-072"],
    "/srv/tftp/boot.ipxe": ["OTX-060", "OTX-061", "OTX-062", "OTX-063", "OTX-064", "OTX-065", "OTX-066",
                            "OTX-075"],
    "/srv/tftp/grub/grub.cfg": ["OTX-071", "OTX-074", "OTX-075", "OTX-077", "OTX-080", "OTX-085", "OTX-086"],
    "/srv/tftp/ks/ks.cfg": ["OTX-100", "OTX-104", "OTX-105", "OTX-107", "OTX-108", "OTX-109", "OTX-110",
                            "OTX-111", "OTX-112", "OTX-114", "OTX-115", "OTX-151"],
    "/srv/tftp/ks/legacy.ks": ["OTX-102"],
    "/srv/tftp/ks/old-root.ks": ["OTX-101"],
    "/srv/tftp/preseed.cfg": ["OTX-109", "OTX-112", "OTX-120", "OTX-121", "OTX-122", "OTX-123", "OTX-124",
                              "OTX-127", "OTX-128"],
    "/srv/tftp/autoinstall/user-data": ["OTX-112", "OTX-130", "OTX-131", "OTX-132", "OTX-133"],
}

_DEMO_EXPECT_PASS: Dict[str, List[str]] = {
    "/etc/default/tftpd-hpa": ["--secure chroot", "tcp_wrappers"],
    "/etc/dnsmasq.conf": ["tftp-secure"],
    "/srv/tftp/pxelinux.cfg/default": ["menu protected"],
    "/srv/tftp/grub/grub.cfg": ["GRUB superusers"],
    "/srv/tftp/boot.ipxe": ["imgverify"],
    "/srv/tftp/ks/ks.cfg": ["rootpw --lock"],
}

def _fake_pe() -> bytes:
    """Minimal unsigned PE32+ header (generated at runtime, never shipped)."""
    b = bytearray(0x200)
    b[0:2] = b"MZ"
    struct.pack_into("<I", b, 0x3C, 0x80)
    b[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HH", b, 0x84, 0x8664, 0)
    struct.pack_into("<H", b, 0x84 + 16, 240)
    opt = 0x80 + 24
    struct.pack_into("<H", b, opt, 0x20B)
    struct.pack_into("<I", b, opt + 108, 16)
    return bytes(b)

def _demo_tree(base: Path, files: Dict[str, Tuple[str, int]]) -> None:
    for rel, (text, mode) in files.items():
        p = base / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        os.chmod(p, mode)
    for d in sorted({p.parent for p in base.rglob("*") if p.is_file()}, key=lambda x: len(x.parts)):
        if d != base:
            os.chmod(d, 0o755)
    os.chmod(base, 0o755)

def _demo_build(tmp: Path) -> Tuple[Path, Path]:
    weak, hard = tmp / "weak", tmp / "hardened"
    _demo_tree(weak, _DEMO_WEAK)
    _demo_tree(hard, _demo_hard_files())
    srv = weak / "srv/tftp"
    (srv / "grubx64.efi").write_bytes(_fake_pe())
    (srv / "snponly.efi").write_bytes(_fake_pe())
    (srv / "pxelinux.0").write_bytes(b"\x00\x01PXELINUX 4.05 2011-12-09 Copyright\x00")
    os.chmod(srv / "pxelinux.0", 0o666)
    (srv / "uploads").mkdir()
    os.chmod(srv / "uploads", 0o777)
    os.symlink("/etc/shadow", srv / "hostshadow")
    os.chmod(srv, 0o777)
    return weak, hard

def _demo_fail(missed: List[str], tag: str, msg: str) -> None:
    err(msg)
    missed.append(tag)

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="otftpx-demo-"))
    missed: List[str] = []
    try:
        weak, hard = _demo_build(tmp)
        print_header("OTftpX self-test")
        info("Weak tree    : " + str(weak))
        info("Hardened tree: " + str(hard))
        res_w = audit_targets(discover(weak), Ctx(str(weak)))
        res_h = audit_targets(discover(hard), Ctx(str(hard)))
        if verbose:
            render_result(res_w, verbose=False)
        by = {r["target"]: r for r in res_w["reports"]}
        for target, exp in _DEMO_EXPECT.items():
            section("weak " + target)
            got = {f["rule"] for f in by.get(target, {}).get("findings", [])}
            for rid in exp:
                if rid in got:
                    ok(rid + "  " + RULES[rid]["title"])
                else:
                    _demo_fail(missed, rid + "@" + target, rid + "  MISSED — " + RULES[rid]["title"])
        section("hardened tree (built from the shipped templates)")
        hby = {r["target"]: r for r in res_h["reports"]}
        for r in res_h["reports"]:
            bad = [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]
            for f in bad:
                _demo_fail(missed, "hardened-fp-" + r["target"], "hardened false positive: " + r["target"] + " " +
                           f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
            if not bad:
                ok("hardened " + r["target"].ljust(34) + " no medium/high/critical (grade " + r["score"]["grade"] + ")")
        for target, words in _DEMO_EXPECT_PASS.items():
            titles = " | ".join(f["title"] for f in hby.get(target, {}).get("findings", []) if f["rule"] == "OTX-197")
            for w in words:
                if w in titles:
                    ok("recognised hardened control: " + w + " (" + target + ")")
                else:
                    _demo_fail(missed, "pass-" + w, "hardened control not recognised: " + w + " (" + target + ")")
        if res_w["overall"]["grade"] not in ("E", "F"):
            _demo_fail(missed, "grade-weak", "weak tree graded " + res_w["overall"]["grade"] + " (expected E/F)")
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            try:
                for res in (res_w, res_h):
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    leaked = [x for x in _DEMO_SECRETS if x in txt and not CONFIG.get("show_secrets")]
                    if leaked:
                        raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                ok("export " + fmt.upper().ljust(5) + " valid, no secret leakage")
            except Exception as e:
                _demo_fail(missed, "export-" + fmt, "export " + fmt + " failed: " + str(e))
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            return 3
        ok("Self-test passed — " + str(sum(len(v) for v in _DEMO_EXPECT.values())) +
           " expected detections present, hardened tree clean.")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
