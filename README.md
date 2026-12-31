<h1 align="center">🦉 OTftpX</h1>

<p align="center"><b>TFTP & PXE Network-Boot Server Config Auditor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OTftpX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OTftpX is an offline, read-only TFTP and PXE network-boot server configuration auditor covering tftpd-hpa, atftpd, inetd/xinetd in.tftpd and dnsmasq TFTP/PXE directives. It analyses iPXE scripts, PXELINUX/GRUB menus and kickstart/preseed/autoinstall files for plaintext credentials, unauthenticated repos and post-install shell scripts, and walks TFTP roots for world-writable images and keys. Secrets are masked and findings export to HTML, TXT, Markdown, JSON, CSV or SARIF.

---

## ✨ Features

- in.tftpd option engine (tftpd-hpa defaults, xinetd server_args, inetd.conf): --create, --secure, --user, remap, scope
- atftpd and dnsmasq TFTP/PXE directives (enable-tftp, tftp-root, tftp-secure, dhcp-boot, pxe-service)
- iPXE script checks: plaintext chainloading, missing imgverify, embedded credentials, boot-time shell
- PXELINUX/GRUB menu checks (MENU MASTER PASSWD, password_pbkdf2, root-shell cmdlines, check_signatures)
- Kickstart/preseed/autoinstall review for plaintext/weak hashes, sshpw and unauthenticated repos
- TFTP root walk for world-writable images, keys and symlinks; secrets masked with HTML/TXT/MD/JSON/CSV/SARIF export
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any TFTP / PXE setting is refused instead of graded

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OTftpX.git
cd OTftpX
pip install .          # installs the `OTftpX` command
# or run it without installing:
python3 -m otftpx
```

## 🚀 Usage

```bash
OTftpX                                   # interactive menu
OTftpX --tftpd-hpa /etc/default/tftpd-hpa
OTftpX --xinetd /etc/xinetd.d/tftp --inetd /etc/inetd.conf
OTftpX --tftp-root /srv/tftp
OTftpX --root /mnt/img --sarif -o otftpx.sarif --min-severity medium --fail-on high
OTftpX --demo
OTftpX --help

# without installing:
python3 -m otftpx --help
OTftpX --root ./image -o report.html            # the file name decides the format
OTftpX --root ./image --accept accepted.json    # known exceptions, see below
OTftpX --root ./image --baseline old.json       # new and resolved findings
OTftpX --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or a file that is not a TFTP / PXE configuration, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "OTX-011", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

## 🗂️ Project layout

A Python package (`otftpx/`): `answer_files`, `audit`, `cli`, `config`, `constants`, `daemons`, `demo`, `deps`, `discovery`, `entry_point`, `export`, `finding_model`, `grub`, `helpers`, `interactive`, `kernel_cmdline`, `knowledge`, `menu`, `paths`, `pxelinux`, `render`, `root_walk`, `rules`, `save`, `secrets`, `session`, `templates`, `accepted`, `compare`, `html_report`, `htmlkit`, `interrupt`, `presence`, `recognise`, `ui`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OTftpX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
