

from __future__ import annotations
from .presence import path_is_dir
from .deps import Any, Dict, List, Path, Tuple, os, stat
from .config import CONFIG
from .discovery import _file_text, sniff_kind
from .finding_model import CONTENT_KINDS
from .helpers import norm_root
from .knowledge import _BOOT_NAME_RE, _LEFTOVER_RE, _SENSITIVE_ROOTS, _SENSITIVE_SUBDIRS, _VCS_DIRS
from .paths import file_mode
from .rules import finding
from .secrets import binary_versions, outdated, pe_signed, secret_scan
from .session import Session

# ═══════════════════════════════════════════════════════════════
# TFTP ROOT WALK
# ═══════════════════════════════════════════════════════════════

def _walk_file(sess: Session, real: Path, root_res: Path, full: Path, rel: str, fdisp: str, secure: bool,
               st: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Checks for one entry below a served root (symlink, perms, leftovers, binaries, secrets)."""
    ff: List[Dict[str, Any]] = []
    fn, low = full.name, full.name.lower()
    lst = full.lstat()
    st["names"].add(low)
    if stat.S_ISLNK(lst.st_mode):
        tgt = os.readlink(full)
        base = str(real) + tgt if secure else str(sess.ctx.real(tgt))
        resolved = Path(os.path.realpath(base if tgt.startswith("/") else str(full.parent / tgt)))
        if root_res != resolved and root_res not in resolved.parents:
            ff.append(finding("OTX-147", file=fdisp, evidence=rel + " → " + tgt))
        return ff
    if not stat.S_ISREG(lst.st_mode):
        return ff
    pm = stat.S_IMODE(lst.st_mode)
    is_boot = bool(_BOOT_NAME_RE.search(fn)) or full.parent.name.lower() in ("pxelinux.cfg", "grub")
    ms = " mode " + oct(pm)[2:].zfill(4)
    if CONFIG.get("check_perms", True) and pm & stat.S_IWOTH:
        st["ww_boot"] += int(is_boot)
        ff.append(finding("OTX-142" if is_boot else "OTX-155", file=fdisp, evidence=rel + ms))
    elif CONFIG.get("check_perms", True) and pm & stat.S_IWGRP and is_boot:
        ff.append(finding("OTX-142", file=fdisp, severity="medium", evidence=rel + " group-writable" + ms))
    if _LEFTOVER_RE.search(fn):
        ff.append(finding("OTX-146", file=fdisp, evidence=rel))
    sess.served.add(str(full.resolve()))
    if low.endswith(".efi") and pe_signed(full) is False:
        st["efi_unsigned"].append(rel)
    if CONFIG.get("binary_versions", True) and low.endswith((".0", ".efi", ".kpxe", ".c32", ".lkrn", ".pxe")):
        for name, ver in binary_versions(full):
            ff.append(finding("OTX-170", file=fdisp, evidence=name + " " + ver + " (" + rel + ")"))
            if outdated(name, ver):
                ff.append(finding("OTX-171", file=fdisp, evidence=name + " " + ver))
    text = _file_text(full) if lst.st_size <= int(CONFIG.get("max_scan_bytes", 524288)) * 8 else None
    if text is None:
        return ff
    if CONFIG.get("secret_scan", True):
        ff.extend(secret_scan(text, fdisp))
        sess.secret_scanned.add(str(full.resolve()))
    k = sniff_kind(full, text)
    if k in CONTENT_KINDS and not _LEFTOVER_RE.search(fn) and full not in sess.discovered[k]:
        sess.discovered[k].append(full)
    return ff

def walk_root(sess: Session, real: Path, disp: str, kind: str, secure: bool
              ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    http = kind == "httproot"
    summary: Dict[str, Any] = {"root": disp, "type": "HTTP root" if http else "TFTP root",
                               "chroot": secure if not http else "-"}
    if not path_is_dir(real):
        ff.append(finding("OTX-012", file=disp, evidence=disp + " does not exist or is not a directory"))
        return ff, summary
    nd = norm_root(disp)
    if nd == "/" or nd in _SENSITIVE_ROOTS:
        ff.append(finding("OTX-190", file=disp, evidence="walk skipped — root is a system directory"))
        return ff, summary
    m = stat.S_IMODE(real.stat().st_mode)
    summary["mode"] = oct(m)[2:].zfill(4)
    if CONFIG.get("check_perms", True) and m & (stat.S_IWOTH | stat.S_IWGRP):
        ff.append(finding("OTX-140" if m & stat.S_IWOTH else "OTX-141", file=disp, evidence="mode " + summary["mode"]))
    max_files, max_depth = int(CONFIG.get("max_files", 5000)), int(CONFIG.get("max_depth", 10))
    root_res = real.resolve()
    st: Dict[str, Any] = {"names": set(), "efi_unsigned": [], "ww_boot": 0}
    nfiles = 0
    for dirpath, dirnames, filenames in os.walk(real, followlinks=False):
        dp = Path(dirpath)
        if len(dp.relative_to(real).parts) >= max_depth:
            dirnames[:] = []
        for d in list(dirnames):
            full = dp / d
            rel = str(full.relative_to(real))
            if full.is_symlink():
                filenames.append(d)
                dirnames.remove(d)
            elif d in _VCS_DIRS:
                ff.append(finding("OTX-154", file=disp + "/" + rel, evidence=d))
                dirnames.remove(d)
            else:
                if d.lower() in _SENSITIVE_SUBDIRS:
                    ff.append(finding("OTX-149", file=disp + "/" + rel, evidence=rel + "/"))
                dm = file_mode(full) or 0
                if CONFIG.get("check_perms", True) and dm & stat.S_IWOTH:
                    ff.append(finding("OTX-143", file=disp + "/" + rel, evidence="mode " + oct(dm)[2:].zfill(4)))
        for fn in filenames:
            nfiles += 1
            if nfiles > max_files:
                break
            full = dp / fn
            rel = str(full.relative_to(real))
            fdisp = disp.rstrip("/") + "/" + rel
            try:
                ff.extend(_walk_file(sess, real, root_res, full, rel, fdisp, secure, st))
            except OSError as e:
                ff.append(finding("OTX-192", file=fdisp, evidence=str(e)))
        if nfiles > max_files:
            ff.append(finding("OTX-190", file=disp, evidence="walk truncated at " + str(max_files) + " files"))
            break
    names = st["names"]
    if not http:
        grub_efi = names & {"grubx64.efi", "grubnetx64.efi", "grubaa64.efi", "grubia32.efi", "grubnetaa64.efi"}
        if grub_efi and not names & {"shimx64.efi", "shim.efi", "shimaa64.efi", "shimia32.efi", "bootx64.efi"}:
            ff.append(finding("OTX-160", file=disp, evidence=", ".join(sorted(grub_efi))))
        ipxe_efi = {"ipxe.efi", "snponly.efi", "snp.efi", "ipxe-snponly.efi"} & names
        if ipxe_efi:
            ff.append(finding("OTX-162", file=disp, evidence=", ".join(sorted(ipxe_efi))))
        if st["efi_unsigned"]:
            ff.append(finding("OTX-163", file=disp, evidence=", ".join(st["efi_unsigned"][:5]) +
                              (" …" if len(st["efi_unsigned"]) > 5 else "")))
    summary["files"] = min(nfiles, max_files)
    summary["writable boot files"] = st["ww_boot"]
    return ff, summary
