<h1 align="center">🦉 OTftpX</h1>

<p align="center"><b>TFTP & PXE Network-Boot Server Config Auditor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OTftpX is an offline, read-only TFTP and PXE network-boot server configuration auditor covering tftpd-hpa, atftpd, inetd/xinetd in.tftpd and dnsmasq TFTP/PXE directives. It analyses iPXE scripts, PXELINUX/GRUB menus and kickstart/preseed/autoinstall files for plaintext credentials, unauthenticated repos and post-install shell scripts, and walks TFTP roots for world-writable images and keys. Secrets are masked and findings export to TXT, Markdown, JSON, CSV or SARIF.

---

## ✨ Features

- in.tftpd option engine (tftpd-hpa defaults, xinetd server_args, inetd.conf): --create, --secure, --user, remap, scope
- atftpd and dnsmasq TFTP/PXE directives (enable-tftp, tftp-root, tftp-secure, dhcp-boot, pxe-service)
- iPXE script checks: plaintext chainloading, missing imgverify, embedded credentials, boot-time shell
- PXELINUX/GRUB menu checks (MENU MASTER PASSWD, password_pbkdf2, root-shell cmdlines, check_signatures)
- Kickstart/preseed/autoinstall review for plaintext/weak hashes, sshpw and unauthenticated repos
- TFTP root walk for world-writable images, keys and symlinks; secrets masked with TXT/MD/JSON/CSV/SARIF export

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
```

## 🗂️ Project layout

A Python package (`otftpx/`): `answer_files`, `audit`, `cli`, `config`, `constants`, `daemons`, `demo`, `deps`, `discovery`, `entry_point`, `export`, `finding_model`, `grub`, `helpers`, `interactive`, `kernel_cmdline`, `knowledge`, `menu`, `paths`, `pxelinux`, `render`, `root_walk`, `rules`, `save`, `secrets`, `session`, `templates`, `ui`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
