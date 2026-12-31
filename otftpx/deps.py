

#!/usr/bin/env python3
# ============================================================
#   OTftpX — TFTP & PXE Network-Boot Server Config Auditor
#     tftpd-hpa | atftpd | xinetd / inetd in.tftpd | dnsmasq
#     iPXE | PXELINUX | GRUB netboot | Kickstart | Preseed
#     Autoinstall | TFTP root permission & secret walks
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 1.0  — Professional Edition
#   License : GPL-3.0
#   Python  : 3.8+
#
#   Changelog v1.0
#   ─────────────────────────────────────────────────────────
#   [NEW]  in.tftpd option engine (tftpd-hpa defaults file,
#          xinetd server_args, inetd.conf):
#          --create, --secure, --user, --permissive, --umask,
#          remap files, listen address scope, tcp_wrappers
#   [NEW]  atftpd OPTIONS, dnsmasq TFTP / PXE directives only
#          (enable-tftp, tftp-root, tftp-secure, dhcp-boot,
#          pxe-service) — DHCP scopes are left to ODhcpX
#   [NEW]  iPXE scripts — plaintext chainloading, imgverify,
#          embedded credentials, boot-time shell
#   [NEW]  PXELINUX / GRUB menus — MENU MASTER PASSWD,
#          superusers / password_pbkdf2, root-shell cmdlines,
#          check_signatures, auto-reinstall defaults
#   [NEW]  Kickstart / preseed / autoinstall — plaintext and
#          weak password hashes, sshpw, unauthenticated repos,
#          curl | sh post-install scripts
#   [NEW]  TFTP root walk — world-writable boot images, keys,
#          tokens, leftovers, escaping symlinks, Secure Boot
#          (unsigned EFI) hints, loader version info
#   [NEW]  Secrets masked everywhere; --root offline images
#   [NEW]  Export TXT / Markdown / JSON / CSV / SARIF 2.1.0
#   [NEW]  Self-test --demo, CI gates --fail-on / --min-severity
# ============================================================

from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import difflib
import io
import ipaddress
import json
import os
import posixpath
import re
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import textwrap
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
