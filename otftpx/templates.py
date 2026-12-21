

from __future__ import annotations
from .deps import Dict, Optional, Tuple, re, textwrap
from .finding_model import CATEGORIES, PRODUCTS
from .rules import RULES

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════

HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "tftpd-hpa": ("tftpd-hpa", """# ── OTftpX hardened baseline — /etc/default/tftpd-hpa ──
TFTP_USERNAME="tftp"                 # unprivileged account, never root
TFTP_DIRECTORY="/srv/tftp"           # dedicated tree: chown -R root:root, dirs 0755, files 0644
TFTP_ADDRESS="10.20.0.5:69"          # provisioning interface only
TFTP_OPTIONS="--secure -v"           # chroot + transfer logging; NO --create / --permissive
# /etc/hosts.deny : in.tftpd: ALL
# /etc/hosts.allow: in.tftpd: 10.20.0.0/255.255.0.0
"""),
    "xinetd": ("xinetd-tftp", """# ── OTftpX hardened baseline — /etc/xinetd.d/tftp ──
service tftp
{
    socket_type    = dgram
    protocol       = udp
    wait           = yes
    user           = root                 # in.tftpd needs root to chroot, then drops to nobody
    server         = /usr/sbin/in.tftpd
    server_args    = -s /srv/tftp -v -u tftp
    bind           = 10.20.0.5
    only_from      = 10.20.0.0/16
    instances      = 50
    per_source     = 10
    cps            = 50 10
    log_on_success += HOST PID
    log_on_failure += HOST
    disable        = no
}
"""),
    "dnsmasq": ("dnsmasq-pxe.conf", """# ── OTftpX hardened baseline — dnsmasq TFTP / PXE options ──
# (DHCP scopes: audit with ODhcpX)
interface=prov0
bind-interfaces
enable-tftp=prov0
tftp-root=/srv/tftp
tftp-secure                    # only files owned by the dnsmasq user are served
user=dnsmasq
tftp-max=50
dhcp-match=set:efi-x86_64,option:client-arch,7
dhcp-boot=tag:efi-x86_64,shimx64.efi
dhcp-boot=tag:!efi-x86_64,pxelinux.0
"""),
    "ipxe": ("boot.ipxe", """#!ipxe
# ── OTftpX hardened baseline — signed HTTPS chainloading ──
# build: make bin-x86_64-efi/ipxe.efi TRUST=/etc/pki/deploy-ca.crt EMBED=boot.ipxe
imgtrust --permanent
set base https://deploy.example.internal/images
kernel ${base}/vmlinuz initrd=initrd.img inst.ks=https://deploy.example.internal/ks.cfg
imgverify vmlinuz ${base}/vmlinuz.sig
initrd ${base}/initrd.img
imgverify initrd.img ${base}/initrd.img.sig
boot
"""),
    "pxelinux": ("pxelinux.cfg-default", """# ── OTftpX hardened baseline — pxelinux.cfg/default ──
UI menu.c32
MENU MASTER PASSWD $6$<mkpasswd -m sha-512>
ALLOWOPTIONS 0
NOESCAPE 1
PROMPT 0
TIMEOUT 100
DEFAULT local
LABEL local
  MENU LABEL Boot from local disk
  MENU DEFAULT
  LOCALBOOT 0
LABEL install
  MENU LABEL Reinstall (password)
  MENU PASSWD $6$<mkpasswd -m sha-512>
  KERNEL vmlinuz
  APPEND initrd=initrd.img inst.ks=https://deploy.example.internal/ks.cfg
"""),
    "grub": ("grub.cfg", """# ── OTftpX hardened baseline — GRUB netboot grub.cfg ──
set superusers="admin"
password_pbkdf2 admin grub.pbkdf2.sha512.10000.<grub-mkpasswd-pbkdf2 output>
set check_signatures=enforce
set timeout=10
set default=0
menuentry 'Boot from local disk' --unrestricted {
  exit
}
menuentry 'Reinstall' --users admin {
  linuxefi /vmlinuz inst.ks=https://deploy.example.internal/ks.cfg
  initrdefi /initrd.img
}
"""),
    "kickstart": ("ks.cfg", """# ── OTftpX hardened baseline — kickstart ──
rootpw --lock
user --name=ops --groups=wheel --iscrypted --password=$6$<mkpasswd -m sha-512>
sshkey --username=ops "ssh-ed25519 AAAA... ops@example"
bootloader --location=mbr --iscrypted --password=grub.pbkdf2.sha512.10000.<...>
selinux --enforcing
firewall --enabled --service=ssh
url --url=https://mirror.example.internal/rocky/9/BaseOS/x86_64/os/
%post --erroronfail
curl -fsSL https://deploy.example.internal/bootstrap.sh -o /root/bootstrap.sh
echo "<sha256>  /root/bootstrap.sh" | sha256sum -c - && sh /root/bootstrap.sh
%end
"""),
    "preseed": ("preseed.cfg", """# ── OTftpX hardened baseline — Debian preseed ──
d-i passwd/root-login boolean false
d-i passwd/username string ops
d-i passwd/user-password-crypted password $6$<mkpasswd -m sha-512>
d-i debian-installer/allow_unauthenticated boolean false
d-i mirror/protocol string https
d-i grub-installer/password-crypted password grub.pbkdf2.sha512.10000.<...>
d-i preseed/late_command string in-target sh -c 'curl -fsSL https://deploy.example.internal/post.sh -o /root/post.sh && sha256sum -c /root/post.sh.sha256 && sh /root/post.sh'
"""),
    "autoinstall": ("user-data", """#cloud-config
# ── OTftpX hardened baseline — Ubuntu autoinstall ──
autoinstall:
  version: 1
  identity:
    hostname: node01
    username: ops
    password: "$6$<mkpasswd -m sha-512>"
  ssh:
    install-server: true
    allow-pw: false
    authorized-keys:
      - ssh-ed25519 AAAA... ops@example
  user-data:
    ssh_pwauth: false
    disable_root: true
"""),
}

def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1]
    return "\n".join(HARDENED_TEMPLATES[k][1] for k in HARDENED_TEMPLATES)

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "OTX-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  product     : " + ("TFTP / PXE (all)" if r["product"] == "all" else PRODUCTS.get(r["product"], r["product"])),
         "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)
