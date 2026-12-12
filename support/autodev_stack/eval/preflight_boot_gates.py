#!/usr/bin/env python3
"""TB-8703N boot hard-gate checker. Exit 0 = PASS, 45 = GATE REJECT.

See autodev_stack/BOOT_HARD_GATES.md. This script is the enforcement point:
serial_session.sh must refuse to fastboot-boot anything that fails here.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import os
import re
import struct
import sys
import zlib

GATE_REJECT = 45
MAX_BOOTIMG_BYTES = 47 * 1024 * 1024
MAX_RAMDISK_BYTES = 32 * 1024 * 1024  # M32ei: gzip ramdisk past ~32 MiB is unreliable
MIN_Y_COUNT = 1100
CMDLINE_MAX = 512

# i2c_4 / i2c_6 — proven SoC hang before USB (even bus-only, even PIO)
FORBIDDEN_I2C = ("i2c@78b8000", "i2c@7af6000")
SDHC1 = "mmc@7824900"

REQUIRED_CONFIG = (
    "BINFMT_ELF",
    "BINFMT_SCRIPT",
    "DEVTMPFS",
    "IKCONFIG",
    "IKCONFIG_PROC",
    "CPUFREQ_DT",
    "ARM_QCOM_CPUFREQ_NVMEM",
    "SPMI",
    "SPMI_MSM_PMIC_ARB",
    "MFD_SPMI_PMIC",
    "REGULATOR_QCOM_SPMI",
    "REGULATOR_FIXED_VOLTAGE",
    "QCOM_CPR4PD",
    "NVMEM_QCOM_QFPROM",
    "TMPFS_XATTR",
    "TMPFS_POSIX_ACL",
    "DRM_MSM",
    "PINCTRL_MSM8953",
    "I2C_QUP",
    "USB_DWC3",
    "USB_CONFIGFS",
)

ANDROID_RAMDISK_MARKERS = (
    "init.rc",
    "system/bin/adbd",
    "default.prop",
    "system/bin/init",
)

DEAD_IMAGE_RES = (
    r"m103-gpu-zap-kmscube",
    r"m104a-fg-only",
    r"m104b-fg-chg-shell",
    r"m104c-android-fg-chg",
    r"m105a-sensor-discovery",
    r"m106a-dvfs-audit",
    r"m107[a-f]-",
    r"m108[ab]-",
    r"m109-goodkernel-myramdisk",
    r"m110[ab]-",
    r"m112-sensor-discovery",
    r"m112c-sensors-conservative",
    r"m112d-busonly",
    r"m112e-pio",
    r"m114-gpu-zap-kmscube",
)

# Content-addressed corpses (filename may not match).
# f70ee1e6 = M99 FRP-permission candidate; rest = fragment / i2c shotgun / 47MiB kmscube.
DEAD_SHA256_PREFIXES = (
    "f70ee1e6",
    "dd0b3d75",  # m103-gpu-zap-kmscube
    "d4ca162d",  # m105a-sensor-discovery
    "ac44850d",  # m106a-dvfs-audit
    "cac7f84d",  # m106a-fallback-nodomain
    "051c8dcd",  # m104a
    "3bc780c6",  # m104b
    "58af8133",  # m104c
)

# Android-only =y (shell m111 does not fail without these).
ANDROID_TMPFS_CONFIG = ("TMPFS_XATTR", "TMPFS_POSIX_ACL")

# Resolve the manifest path when invoked by the kernel's preflight wrapper.
from pathlib import Path
_gate_path = Path(globals().get("base", __file__)).resolve()
_serial_path = next((p / "TB8703/private/host/serialno" for p in _gate_path.parents
                     if (p / "TB8703/private/host/serialno").is_file()), None)
REQUIRED_SERIALNO = os.environ.get("TB8703N_SERIALNO") or (
    _serial_path.read_text().strip() if _serial_path else ""
)

# July-era images (m14–m32 and notebook names TB8703N-M4-…): skip the M102
# =y floor, panic= tokens, vph_pwr, and leftover dtsi HS400. Do NOT use
# IGNORECASE on a bare "TB8703N-M" — that would match every tb8703n-m111….
HISTORICAL_RE = re.compile(
    r"(?:"
    r"tb8703n-m(?:1[4-9]|2[0-9]|3[0-2])[a-z]*[-.]"
    r"|tb8703n-m28(?:-|$)"
    r"|TB8703N-M(?:[1-9]|1[0-9]|2[0-9]|3[0-2])[a-z]*[-.]"
    r")"
)
# Known-good small kernels from the 2026-08-13 bisect that still boot.
ALLOW_SMALL_KERNEL_RE = re.compile(
    r"(tb8703n-m28|tb8703n-m27-usb-shell|tb8703n-m109b-goodkernel-fixed)",
    re.I,
)

fails: list[str] = []
warns: list[str] = []


def fail(gid: str, msg: str) -> None:
    fails.append(f"{gid}: {msg}")


def warn(gid: str, msg: str) -> None:
    warns.append(f"{gid}: {msg}")


def is_historical(name: str) -> bool:
    return bool(HISTORICAL_RE.search(name) or ALLOW_SMALL_KERNEL_RE.search(name))


def parse_bootimg(path: str) -> dict:
    data = open(path, "rb").read()
    if data[:8] != b"ANDROID!":
        raise ValueError(f"not an Android boot image: {path}")
    kernel_size, kernel_addr, ramdisk_size, ramdisk_addr, second_size, second_addr, tags_addr, page_size = struct.unpack_from(
        "<8I", data, 8
    )
    cmdline = data[64 : 64 + 512].split(b"\x00", 1)[0].decode("utf-8", "replace")
    extra = data[608 : 608 + 1024].split(b"\x00", 1)[0].decode("utf-8", "replace")
    kernel_off = page_size
    ramdisk_off = kernel_off + ((kernel_size + page_size - 1) // page_size) * page_size
    return {
        "size": len(data),
        "page_size": page_size,
        "cmdline": cmdline,
        "extra_cmdline": extra,
        "kernel": data[kernel_off : kernel_off + kernel_size],
        "ramdisk": data[ramdisk_off : ramdisk_off + ramdisk_size],
    }


def find_dtb(blob: bytes) -> bytes | None:
    magic = b"\xd0\x0d\xfe\xed"
    last = None
    start = 0
    while True:
        i = blob.find(magic, start)
        if i < 0:
            break
        if i + 8 <= len(blob):
            tot = struct.unpack(">I", blob[i + 4 : i + 8])[0]
            if 64 <= tot <= 2 * 1024 * 1024 and i + tot <= len(blob):
                last = blob[i : i + tot]
        start = i + 4
    return last


def fdt_nodes(blob: bytes) -> dict[str, dict]:
    """Return {path: {prop: value_bytes}} for every FDT node."""
    magic, _totalsize, off_struct, off_strings, _off_rsv, _ver, _lc, _cpu, sz_strings, sz_struct = struct.unpack_from(
        ">10I", blob, 0
    )
    if magic != 0xD00DFEED:
        raise ValueError("bad FDT magic")
    st = blob[off_struct : off_struct + sz_struct]
    strings = blob[off_strings : off_strings + sz_strings]
    nodes: dict[str, dict] = {}
    path: list[str] = []
    pos = 0
    while pos < len(st):
        token = struct.unpack_from(">I", st, pos)[0]
        pos += 4
        if token == 0x00000001:  # BEGIN_NODE
            end = st.find(b"\x00", pos)
            name = st[pos:end].decode("utf-8", "replace") or "/"
            pos = (end + 1 + 3) & ~3
            path.append(name)
            nodes["/".join(path)] = {}
        elif token == 0x00000002:  # END_NODE
            if path:
                path.pop()
        elif token == 0x00000003:  # PROP
            plen, nameoff = struct.unpack_from(">II", st, pos)
            pos += 8
            value = st[pos : pos + plen]
            pos = (pos + plen + 3) & ~3
            nend = strings.find(b"\x00", nameoff)
            pname = strings[nameoff:nend].decode("utf-8", "replace")
            if path:
                nodes["/".join(path)][pname] = value
        elif token == 0x00000004:  # NOP
            continue
        elif token == 0x00000009:  # END
            break
        else:
            break
    return nodes


def node_status(nodes: dict[str, dict], nodename: str) -> str | None:
    """Status of the first node whose last path component equals nodename."""
    for path, props in nodes.items():
        if path.rsplit("/", 1)[-1] == nodename:
            raw = props.get("status")
            if raw is None:
                return "ok-default"
            return raw.split(b"\x00", 1)[0].decode("ascii", "replace")
    return None


def node_has_prop(nodes: dict[str, dict], nodename: str, prop: str) -> bool:
    for path, props in nodes.items():
        if path.rsplit("/", 1)[-1] == nodename and prop in props:
            return True
    return False


def decompress_ramdisk(blob: bytes) -> bytes:
    if blob[:2] == b"\x1f\x8b":
        return gzip.decompress(blob)
    if blob[:4] == b"0707":
        return blob
    try:
        return gzip.decompress(blob)
    except OSError:
        d = zlib.decompressobj(-zlib.MAX_WBITS)
        return d.decompress(blob)


def cpio_entries(raw: bytes) -> dict[str, bytes]:
    """newc cpio → {name: content}. Directories have empty content."""
    out: dict[str, bytes] = {}
    pos = 0
    while pos + 110 <= len(raw):
        if raw[pos : pos + 6] not in (b"070701", b"070702"):
            break
        namesize = int(raw[pos + 94 : pos + 102], 16)
        filesize = int(raw[pos + 54 : pos + 62], 16)
        name_start = pos + 110
        name = raw[name_start : name_start + namesize - 1].decode("utf-8", "replace")
        pos = (name_start + namesize + 3) & ~3
        data = raw[pos : pos + filesize]
        pos = (pos + filesize + 3) & ~3
        if name == "TRAILER!!!":
            break
        out[name.lstrip("./")] = data
    return out


def elf_type(blob: bytes) -> int | None:
    if len(blob) < 18 or blob[:4] != b"\x7fELF":
        return None
    return struct.unpack_from("<H", blob, 16)[0]


def _gunzip_prefix(blob: bytes) -> bytes | None:
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        out = d.decompress(blob, 16 * 1024 * 1024)
        out += d.flush()
        return out
    except (OSError, zlib.error):
        # zlib.error is not an OSError: an IKCFG_ST byte coincidence in
        # a COMPRESSED kernel payload (first seen: m205a build #34,
        # 2026-08-17) must degrade to "no ikconfig", not crash the gate.
        return None


def extract_ikconfig(blob: bytes) -> str | None:
    needle = b"IKCFG_ST"
    i = blob.find(needle)
    if i < 0:
        return None
    raw = _gunzip_prefix(blob[i + 8 :])
    if raw is None:
        return None
    return raw.decode("utf-8", "replace")


def parse_config_text(text: str) -> dict[str, str]:
    cfg = {}
    y = 0
    for line in text.splitlines():
        if line.startswith("CONFIG_") and "=" in line:
            k, v = line.split("=", 1)
            cfg[k[7:]] = v
            if v == "y":
                y += 1
    cfg["_Y_COUNT"] = str(y)
    return cfg


def check_config(
    cfg: dict[str, str],
    label: str,
    historical: bool,
    android: bool | None = None,
) -> None:
    y = int(cfg.get("_Y_COUNT", "0"))
    if not historical and y < MIN_Y_COUNT:
        fail(
            "G1-CONFIG-FRAGMENT",
            f"{label} has {y} =y symbols (floor {MIN_Y_COUNT}); "
            "base on M102-known-good.config, never m1.config/allnoconfig+fragment",
        )
    missing = [
        s
        for s in REQUIRED_CONFIG
        if s not in ANDROID_TMPFS_CONFIG and cfg.get(s) != "y"
    ]
    if missing and not historical:
        fail(
            "G1-CONFIG-FRAGMENT",
            f"{label} missing required =y: {', '.join(missing)}",
        )
    missing_tmpfs = [s for s in ANDROID_TMPFS_CONFIG if cfg.get(s) != "y"]
    if missing_tmpfs and not historical and android is not False:
        fail(
            "G2-TMPFS-XATTR",
            f"{label} missing {', '.join(missing_tmpfs)} (M32ej: Android boot_completed)",
        )


def dts_is_include_only(text: str) -> bool:
    """Variant files #include the board DTS; inherited properties live there."""
    return 'msm8953-lenovo-tb8703n.dts"' in text or "msm8953-lenovo-tb8703n.dts>" in text


def dts_first_status(text: str, ref: str) -> str | None:
    """Brace-aware first `status` inside `&ref { ... }` or `label: i2c@...`."""
    patterns = [rf"&{re.escape(ref)}\s*\{{", rf"\b{re.escape(ref)}\s*\{{"]
    start = -1
    for pat in patterns:
        m = re.search(pat, text)
        if m:
            start = m.end() - 1
            break
    if start < 0:
        return None
    depth = 0
    i = start
    body_start = None
    while i < len(text):
        c = text[i]
        if c == "{":
            depth += 1
            if depth == 1:
                body_start = i + 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                body = text[body_start:i]
                # only the node's own properties: ignore nested braces
                own, d = [], 0
                for ch in body:
                    if ch == "{":
                        d += 1
                    elif ch == "}":
                        d -= 1
                    elif d == 0:
                        own.append(ch)
                own_s = "".join(own)
                m = re.search(r'status\s*=\s*"([^"]+)"', own_s)
                return m.group(1) if m else "ok-default"
        i += 1
    return None


def check_dts_source(text: str, label: str) -> None:
    for ref, addr in (("i2c_4", "78b8000"), ("i2c_6", "7af6000")):
        st = dts_first_status(text, ref)
        if st == "okay":
            fail(
                "G1-I2C-SSC",
                f"{label}: &{ref} (i2c@{addr}) status=okay — proven SoC hang, even bus-only/PIO",
            )
    # Variant files #include the board DTS; skip-gpio / vph / splash live there.
    if dts_is_include_only(text):
        return
    if "qcom,skip-gpio-get-direction" not in text:
        fail(
            "G1-TLMM-SKIPGPIO",
            f"{label}: missing qcom,skip-gpio-get-direction on TLMM",
        )
    if "msm8953.dtsi" in text:
        compact = re.sub(r"\s+", "", text)
        if "/delete-node/&cont_splash_mem" not in compact:
            fail(
                "G1-CONT-SPLASH",
                f"{label}: missing /delete-node/ &cont_splash_mem "
                "(lk2nd pass-simplefb hits FDT_ERR_EXISTS, M32bv)",
            )
    if "vph_pwr" not in text and "vph-pwr-regulator" not in text:
        fail(
            "G1-VPH-PWR",
            f"{label}: missing vph_pwr fixed regulator (M26: USB never enumerates)",
        )
    if re.search(r'^\s*mmc-hs400-1_8v\s*;', text, re.M):
        fail(
            "G2-HS400",
            f"{label}: mmc-hs400-1_8v is set; stay on verified HS200 (M69)",
        )
    if re.search(r"touchscreen@|himax,hx852", text) and "himax,split-read-transfer" not in text:
        warn(
            "G2-HIMAX",
            f"{label}: Himax node without himax,split-read-transfer (M38 QUP v2 workaround)",
        )
    if re.search(r"&timer\s*\{[^}]*clock-frequency", text, re.S) or re.search(
        r'compatible\s*=\s*"[^"]*arm,armv8-timer[\s\S]{0,500}clock-frequency',
        text,
    ):
        fail(
            "G1-TIMER",
            f"{label}: armv8-timer has clock-frequency — do not override CNTFRQ "
            "(M29: 19.20 MHz from firmware)",
        )
    if "lenovo,tb8703n-qusb2-phy" not in text and not dts_is_include_only(text):
        if re.search(r"&hsusb_phy\s*\{", text) or "qcom,msm8953-qusb2-phy" in text:
            fail(
                "G1-QUSB2-COMPAT",
                f"{label}: HS PHY must keep compatible lenovo,tb8703n-qusb2-phy "
                "(USB-01: generic msm8996 TUNE table does not enumerate)",
            )
    if re.search(r'&usb3_dwc3\s*\{[^}]*dr_mode\s*=\s*"(host|otg)"', text, re.S):
        fail(
            "G1-USB-DRMODE",
            f"{label}: &usb3_dwc3 dr_mode is not peripheral — gadget/ADB evidence channel dies",
        )
    if re.search(r"&usb3(_dwc3)?\s*\{[^}]*\bextcon\s*=", text, re.S):
        fail(
            "G2-USB-EXTCON",
            f"{label}: usb3 consumes extcon — smbchg APSD can steal the gadget (CHG-01)",
        )


def _node_basename(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def _u32s(raw: bytes) -> list[int]:
    n = len(raw) // 4
    if n == 0:
        return []
    return list(struct.unpack(">" + "I" * n, raw[: n * 4]))


def _prop_str(raw: bytes | None) -> str:
    if not raw:
        return ""
    return raw.split(b"\x00", 1)[0].decode("ascii", "replace")


def nodes_with_compatible(nodes: dict[str, dict], needle: bytes):
    for path, props in nodes.items():
        if needle in props.get("compatible", b""):
            yield path, props


def dtb_has_cont_splash(nodes: dict[str, dict]) -> bool:
    for path in nodes:
        last = _node_basename(path)
        if last.startswith("cont-splash") or "cont_splash" in last:
            return True
    return False


def dtb_has_vph_pwr(nodes: dict[str, dict]) -> bool:
    for path, props in nodes.items():
        last = _node_basename(path)
        if "vph-pwr" in last or last.startswith("vph_pwr"):
            return True
        raw = props.get("regulator-name")
        if raw is None:
            continue
        if _prop_str(raw) == "vph_pwr":
            return True
    return False


def check_dtb(dtb: bytes, cfg: dict[str, str] | None, historical: bool) -> None:
    nodes = fdt_nodes(dtb)
    for name in FORBIDDEN_I2C:
        st = node_status(nodes, name)
        if st in ("okay", "ok", "ok-default"):
            fail(
                "G1-I2C-SSC",
                f"DTB {name} status={st} — enabling i2c_4/i2c_6 hangs before USB",
            )
    pinctrl_on = bool(cfg and cfg.get("PINCTRL_MSM8953") == "y")
    skip_valued = False
    has_skip = False
    for props in nodes.values():
        if "qcom,skip-gpio-get-direction" in props:
            has_skip = True
            if len(props["qcom,skip-gpio-get-direction"]) > 0:
                skip_valued = True
    if pinctrl_on and not has_skip:
        fail(
            "G1-TLMM-SKIPGPIO",
            "PINCTRL_MSM8953=y but DTB lacks qcom,skip-gpio-get-direction (M33b external abort)",
        )
    if skip_valued:
        fail(
            "G1-TLMM-SKIPGPIO",
            "qcom,skip-gpio-get-direction must be a whole-chip boolean "
            "(empty property), not a pin list (TLMM-01)",
        )
    if node_has_prop(nodes, SDHC1, "pinctrl-0"):
        if cfg and cfg.get("PINCTRL_MSM8953") == "y":
            fail(
                "G1-SDC1-PINCTRL",
                f"{SDHC1} has pinctrl-0 while PINCTRL_MSM8953=y; SDC1 must keep bootloader mux (M30/M69 TLMM abort)",
            )
        else:
            warn(
                "G1-SDC1-PINCTRL",
                f"{SDHC1} has pinctrl-0 (fatal only when PINCTRL_MSM8953=y)",
            )
    if not historical:
        if dtb_has_cont_splash(nodes):
            fail(
                "G1-CONT-SPLASH",
                "DTB still has cont-splash@* — lk2nd pass-simplefb stops at FDT_ERR_EXISTS (M32bv)",
            )
        if not dtb_has_vph_pwr(nodes):
            fail(
                "G1-VPH-PWR",
                "DTB missing vph_pwr / vph-pwr-regulator (M26: USB never enumerates)",
            )
        board_ok = False
        msm_ok = False
        for props in nodes.values():
            if "qcom,board-id" in props:
                cells = _u32s(props["qcom,board-id"])
                if len(cells) >= 1 and cells[0] == 8:
                    board_ok = True
            if "qcom,msm-id" in props:
                cells = _u32s(props["qcom,msm-id"])
                if len(cells) >= 1 and cells[0] == 293:
                    msm_ok = True
        if not board_ok:
            fail(
                "G1-BOARD-ID",
                "DTB missing qcom,board-id = <8 0> — lk2nd first-match will reject or pick the wrong DTB",
            )
        if not msm_ok:
            fail(
                "G1-BOARD-ID",
                "DTB missing qcom,msm-id = <293 0> (MSM8953 MTP id used by lk2nd match)",
            )
        phy_ok = False
        saw_qusb = False
        for path, props in nodes_with_compatible(nodes, b"qusb2-phy"):
            saw_qusb = True
            if b"lenovo,tb8703n-qusb2-phy" in props.get("compatible", b""):
                phy_ok = True
        if saw_qusb and not phy_ok:
            fail(
                "G1-QUSB2-COMPAT",
                "DTB HS PHY lacks compatible lenovo,tb8703n-qusb2-phy "
                "(USB-01: generic TUNE table does not enumerate)",
            )
        for path, props in nodes_with_compatible(nodes, b"snps,dwc3"):
            mode = _prop_str(props.get("dr_mode"))
            if mode == "host":
                fail(
                    "G1-USB-DRMODE",
                    f"DTB {path} dr_mode=host — USB gadget will not enumerate",
                )
            elif mode and mode != "peripheral":
                fail(
                    "G1-USB-DRMODE",
                    f"DTB {path} dr_mode={mode}; contract is peripheral (USB-02)",
                )
            elif not mode:
                warn(
                    "G1-USB-DRMODE",
                    f"DTB {path} has no dr_mode; production DTS sets peripheral",
                )
        for path, props in nodes.items():
            last = _node_basename(path)
            if last in ("usb@70f8800", "usb@7000000") and "extcon" in props:
                fail(
                    "G2-USB-EXTCON",
                    f"DTB {path} has extcon — smbchg can steal the gadget (CHG-01)",
                )
        for path, props in nodes_with_compatible(nodes, b"arm,armv8-timer"):
            if "clock-frequency" in props:
                hz = _u32s(props["clock-frequency"])
                fail(
                    "G1-TIMER",
                    f"DTB {path} sets clock-frequency={hz[:1]} — do not override "
                    "CNTFRQ (M29: firmware 19.20 MHz)",
                )
    if node_has_prop(nodes, SDHC1, "mmc-hs400-1_8v"):
        if historical:
            warn(
                "G2-HS400",
                f"{SDHC1} has mmc-hs400-1_8v (fatal on new images; M69 stays on HS200)",
            )
        else:
            fail(
                "G2-HS400",
                f"{SDHC1} has mmc-hs400-1_8v; stay on verified HS200 192 MHz (M69)",
            )
    for path, props in nodes.items():
        last = _node_basename(path)
        compat = props.get("compatible", b"")
        if last.startswith("touchscreen@") or b"himax" in compat:
            if "himax,split-read-transfer" not in props:
                warn(
                    "G2-HIMAX",
                    f"DTB {last} lacks himax,split-read-transfer (M38 QUP v2 workaround)",
                )


def is_android_ramdisk(ents: dict[str, bytes]) -> bool:
    names = set(ents)
    if any(m in names for m in ANDROID_RAMDISK_MARKERS):
        return True
    return any(n == "init.rc" or n.endswith("/init.rc") for n in names)


def _decode_text(data: bytes) -> str:
    return data.decode("utf-8", "replace")


def _is_policy_text(name: str) -> bool:
    """Ramdisk files that historically held G2 contracts — including wrapper init."""
    base = name.rsplit("/", 1)[-1]
    if base in ("init", "init.sh", "default.prop", "build.prop"):
        return True
    if base.endswith((".rc", ".prop")):
        return True
    if "fstab" in base:
        return True
    return False


def _iter_policy_texts(ents: dict[str, bytes]):
    for n, data in ents.items():
        if not data or len(data) > 2 * 1024 * 1024:
            continue
        if not _is_policy_text(n):
            continue
        yield n, _decode_text(data)


def _uncommented_lines(text: str):
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        yield s


def _line_mounts_real_userdata(line: str) -> bool:
    """M92 iron: busybox init did `mount -t ext4 … /dev/mmcblk0p49 /android/data`."""
    if re.search(r"\btmpfs\b", line):
        return False
    if re.search(r"first_stage_mount", line) and "userdata" in line:
        return True
    if re.search(r"mount\s+-t\s+ext4\b", line) and re.search(
        r"/(?:android/)?data\b", line
    ):
        return True
    if re.search(
        r"mount\s+.*(?:/dev/mmcblk0p49\b|by-name/userdata\b|\buserdata\b)",
        line,
    ) and re.search(r"/(?:android/)?data\b|\buserdata\b", line):
        return True
    return False


def _bind_mount_srcs(line: str) -> list[str]:
    srcs = []
    for pat in (
        r"mount\s+--bind\s+(\S+)\s+(\S+)",
        r"mount\s+-o\s+\S*bind\S*\s+(\S+)\s+(\S+)",
    ):
        m = re.search(pat, line)
        if m:
            srcs.append(m.group(1).strip("\"'"))
    return srcs


def _cpio_kind(ents: dict[str, bytes], path: str) -> str:
    """'dir' if path has children in cpio, 'file' if a leaf exists, else 'missing'."""
    p = path.lstrip("./")
    cands = [p]
    if p.startswith("android/"):
        cands.append(p[len("android/") :])
    else:
        cands.append("android/" + p)
    for c in cands:
        if any(n.startswith(c + "/") for n in ents):
            return "dir"
        if c in ents:
            return "file"
    return "missing"


def check_android_ramdisk(ents: dict[str, bytes], cfg: dict[str, str] | None) -> None:
    """G2 checks that only apply to Android first-stage ramdisks, not busybox."""
    if cfg and cfg.get("COMPAT") != "y":
        fail(
            "G2-COMPAT",
            "Android ramdisk but CONFIG_COMPAT!=y (M32s: vendor 32-bit blobs)",
        )
    extra = (cfg or {}).get("EXTRA_FIRMWARE", "")
    if "a530_pm4" not in extra or "a530_pfp" not in extra:
        warn(
            "G2-FIRMWARE",
            "Android ramdisk: CONFIG_EXTRA_FIRMWARE must embed a530_pfp.fw a530_pm4.fw "
            "(M76/M78 ramdisk /lib/firmware path is NEGATIVE)",
        )
    names = set(ents)
    has_adbd_keys = any(
        n.endswith("data/misc/adb/adb_keys") or n == "adb_keys" for n in names
    )
    has_right = any(n.endswith("data/misc/adb/adb_keys") for n in names)
    has_wrong_only = "adb_keys" in names and not has_right
    if has_wrong_only:
        fail(
            "G2-ADB-KEYS",
            "host key at /adb_keys only; adbd reads /data/misc/adb/adb_keys (M80 NEGATIVE, M81 PASS)",
        )
    elif has_adbd_keys and not has_right:
        warn("G2-ADB-KEYS", "adb_keys present but not at data/misc/adb/adb_keys")

    for n, text in _iter_policy_texts(ents):
        if re.search(
            r"sys\.usb\.controller(?:\s+|=)7000000\.dwc3",
            text,
        ):
            fail(
                "G2-UDC-NAME",
                f"ramdisk {n} sets sys.usb.controller=7000000.dwc3; "
                "mainline UDC is 7000000.usb (M32aw)",
            )
        if re.search(
            r'write\s+/config/usb_gadget/g1/UDC\s+"none"',
            text,
        ) or re.search(
            r"write\s+/config/usb_gadget/g1/UDC\s+none\b",
            text,
        ):
            fail(
                "G2-UDC-UNBIND",
                f"ramdisk {n} unbinds UDC with 'none'; mainline wants empty string (M32)",
            )
        if "/android/system_ext/bin/adb_root" in text:
            fail(
                "G2-ADB-ROOT",
                f"ramdisk {n} binds adb_root at /android/system_ext/bin/adb_root "
                "(missing system/); that kills init (M32bq). "
                "Need /android/system/system_ext/bin/adb_root",
            )
        if re.search(r"^[^#\n]*\bro\.frp\.pst\s*=\s*\S+", text, re.M):
            fail(
                "G2-FRP",
                f"ramdisk {n} sets ro.frp.pst — PDB EACCES then Watchdog kills "
                "system_server; giving write permission can format FRP (M32ct/M99)",
            )
        for line in _uncommented_lines(text):
            if _line_mounts_real_userdata(line):
                fail(
                    "G2-PERSIST-DATA",
                    f"ramdisk {n} mounts real userdata/ext4 /data from init — "
                    "~39 s back to fastboot (M92). Leave /data to vold",
                )
            for src in _bind_mount_srcs(line):
                kind = _cpio_kind(ents, src)
                if kind == "dir":
                    fail(
                        "G2-SWITCH-ROOT-DIRBIND",
                        f"ramdisk {n} bind-mounts directory {src}; "
                        "BusyBox switch_root clears dir contents (M101 r3). "
                        "Use tmpfs+copy; file binds are OK",
                    )
                elif kind == "missing":
                    warn(
                        "G2-SWITCH-ROOT-DIRBIND",
                        f"ramdisk {n} bind-mounts {src} (not in cpio; "
                        "cannot tell file vs directory)",
                    )

    check_android_props(ents)
    check_android_fstab(ents)


def _prop_assignments(ents: dict[str, bytes]) -> dict[str, set[str]]:
    vals: dict[str, set[str]] = {}
    for n, text in _iter_policy_texts(ents):
        if "fstab" in n.rsplit("/", 1)[-1]:
            continue
        for m in re.finditer(
            r"^(?:setprop\s+)?(ro\.[A-Za-z0-9.]+)\s*=\s*(\S*)",
            text,
            re.M,
        ):
            vals.setdefault(m.group(1), set()).add(m.group(2).strip('"'))
    return vals


def check_android_props(ents: dict[str, bytes]) -> None:
    vals = _prop_assignments(ents)
    zygote = vals.get("ro.zygote", set())
    if "zygote64" in zygote:
        abilist32 = vals.get("ro.product.cpu.abilist32", set()) | vals.get(
            "ro.vendor.product.cpu.abilist32", set()
        )
        dirty = {v for v in abilist32 if v and "armeabi" in v}
        cleared = {v for v in abilist32 if v == ""}
        if dirty and not cleared:
            fail(
                "G2-ZYGOTE",
                "ro.zygote=zygote64 with 32-bit ABI ads "
                f"{sorted(dirty)} and no empty abilist32 overlay — "
                "finishBooting connects missing zygote_secondary (M99/M100)",
            )


def check_android_fstab(ents: dict[str, bytes]) -> None:
    for n, data in ents.items():
        base = n.rsplit("/", 1)[-1]
        if "fstab" not in base or not data:
            continue
        text = _decode_text(data)
        for line in text.splitlines():
            s = line.strip()
            if s.startswith("#") or not s:
                continue
            if "userdata" in s and "first_stage_mount" in s:
                fail(
                    "G2-PERSIST-DATA",
                    f"ramdisk {n} first_stage_mounts userdata — vold conflict, "
                    "~39 s back to fastboot (M92)",
                )


def check_ramdisk(rd: bytes, cfg: dict[str, str] | None) -> None:
    try:
        raw = decompress_ramdisk(rd)
    except Exception as e:  # noqa: BLE001
        fail("G1-RAMDISK-PIE", f"cannot decompress ramdisk: {e}")
        return
    ents = cpio_entries(raw)
    names = set(ents)
    for d in ("dev", "proc", "sys"):
        if d not in names and f"{d}/" not in names and not any(
            n == d or n.startswith(d + "/") for n in names
        ):
            fail("G1-RAMDISK-MOUNTS", f"ramdisk missing /{d} (init cannot exec)")

    candidates = []
    for n in ("init", "bin/busybox", "sbin/busybox", "busybox"):
        if n in ents and ents[n]:
            candidates.append((n, ents[n]))
    # also any *busybox*
    for n, data in ents.items():
        if n.endswith("busybox") and data:
            candidates.append((n, data))

    saw_elf = False
    for n, data in candidates:
        et = elf_type(data)
        if et is None:
            continue
        saw_elf = True
        if et == 3:  # ET_DYN = PIE
            fail(
                "G1-RAMDISK-PIE",
                f"ramdisk {n} is ELF ET_DYN (static-PIE); Alpine busybox-static cannot be /init. "
                "Use the plain-static busybox (BuildID 360bcb77…)",
            )
    if not saw_elf:
        warn("G1-RAMDISK-PIE", "no ELF init/busybox found in ramdisk (ok for Android first-stage)")
    if is_android_ramdisk(ents):
        check_android_ramdisk(ents, cfg)


def check_cmdline(cmd: str, extra: str, historical: bool, android: bool) -> None:
    if extra.strip():
        fail(
            "G0-CMDLINE-512",
            "boot header additional cmdline is non-empty; lk2nd drops it entirely "
            "(M101 r1 live truncated at logleve) — put tokens in the primary cmdline",
        )
    n = len(cmd.encode("utf-8"))
    if n > CMDLINE_MAX:
        fail("G0-CMDLINE-512", f"primary cmdline is {n} bytes > {CMDLINE_MAX}")
        fail("G1-CMDLINE-LEN", f"primary cmdline is {n} bytes > {CMDLINE_MAX}")
    if "androidboot.mode=charger" in cmd:
        fail(
            "G2-CHARGER-MODE",
            "cmdline has androidboot.mode=charger — charger UI 10s shutdown (M98/M102)",
        )
    if android and "androidboot.mode=normal" not in cmd:
        fail(
            "G0-CHARGER-MODE",
            "Android ramdisk missing androidboot.mode=normal — "
            "lk2nd may inherit charger (M98 yellow sun)",
        )
    if "lk2nd.pass-simplefb" in cmd and "xrgb8888" not in cmd:
        msg = (
            "lk2nd.pass-simplefb present without xrgb8888 "
            "(M53 RGB888 ghosting; M54 needs 32bpp stride 4800)"
        )
        if android:
            fail("G2-SIMPLEFB", msg)
        else:
            warn("G2-SIMPLEFB", msg)
    elif android and "lk2nd.pass-simplefb=xrgb8888" not in cmd:
        if "lk2nd.m102=1" in cmd:
            warn(
                "G2-SIMPLEFB",
                "Android has lk2nd.m102=1 without pass-simplefb=xrgb8888; "
                "DISPLAY-02 KMS is UNTESTED (M102 never booted)",
            )
        else:
            fail(
                "G2-SIMPLEFB",
                "Android missing lk2nd.pass-simplefb=xrgb8888 "
                "(M54; do not drop the token until DISPLAY-02 is verified)",
            )
    if android and "firmware_class.path=/vendor/firmware" not in cmd:
        warn(
            "G2-FIRMWARE",
            "Android cmdline missing firmware_class.path=/vendor/firmware "
            "(M86: zap a506_zap.mdt loads from vendor, not ramdisk /lib/firmware)",
        )
    if "stack_guard_gap=0" in cmd:
        warn(
            "G0-CMDLINE-512",
            "stack_guard_gap=0 is a no-op on this mainline and wastes the 512-byte window (M101 r2)",
        )
    if "androidboot.serialno=" in cmd and f"androidboot.serialno={REQUIRED_SERIALNO}" not in cmd:
        fail(
            "G0-IDENT",
            f"cmdline androidboot.serialno is not {REQUIRED_SERIALNO} — wrong tablet",
        )
    if historical:
        return
    if "lk2nd.m28=finite-wdt-shell" not in cmd:
        fail("G1-WDT-TOKENS", "cmdline missing lk2nd.m28=finite-wdt-shell")
    if "lk2nd.wdt_seconds=" not in cmd:
        fail("G1-WDT-TOKENS", "cmdline missing lk2nd.wdt_seconds= (need <=300 for unattended)")
    if "panic=10" not in cmd or "panic_on_oops=1" not in cmd:
        fail("G1-WDT-TOKENS", "cmdline missing panic=10 panic_on_oops=1")


def check_filename(path: str) -> None:
    base = os.path.basename(path)
    for pat in DEAD_IMAGE_RES:
        if re.search(pat, base):
            fail(
                "G1-DEAD-IMAGE",
                f"{base} matches quarantined pattern /{pat}/ — do not re-boot; see BOOT_HARD_GATES.md",
            )


def check_image_hash(path: str) -> None:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    digest = h.hexdigest()
    for pfx in DEAD_SHA256_PREFIXES:
        if digest.startswith(pfx):
            fail(
                "G1-DEAD-IMAGE",
                f"{os.path.basename(path)} sha256 {digest[:16]}… matches "
                f"quarantined prefix {pfx} (M99 FRP-permission candidate)",
            )


def main() -> int:
    fails.clear()
    warns.clear()
    ap = argparse.ArgumentParser(description="TB-8703N boot hard gates")
    ap.add_argument("bootimg", nargs="?", help="Android boot v0 image")
    ap.add_argument("--config", help="kernel .config to check")
    ap.add_argument("--dts", help="board .dts source to check")
    args = ap.parse_args()
    if not args.bootimg and not args.config and not args.dts:
        ap.error("need a boot.img and/or --config/--dts")

    cfg = None
    if args.config:
        text = open(args.config, encoding="utf-8", errors="replace").read()
        cfg = parse_config_text(text)
        check_config(cfg, args.config, historical=False)

    if args.dts:
        text = open(args.dts, encoding="utf-8", errors="replace").read()
        check_dts_source(text, args.dts)

    if args.bootimg:
        path = args.bootimg
        if not os.path.isfile(path):
            fail("G1-DEAD-IMAGE", f"image not found: {path}")
        else:
            hist = is_historical(os.path.basename(path))
            check_filename(path)
            check_image_hash(path)
            sz = os.path.getsize(path)
            if sz > MAX_BOOTIMG_BYTES:
                fail(
                    "G1-IMAGE-SIZE",
                    f"{sz} bytes > 47 MiB fastboot-boot ceiling (lk2nd Status read failed)",
                )
            try:
                img = parse_bootimg(path)
            except ValueError as e:
                fail("G1-DEAD-IMAGE", str(e))
                img = None
            if img:
                android = False
                if img["ramdisk"]:
                    if len(img["ramdisk"]) > MAX_RAMDISK_BYTES:
                        fail(
                            "G1-RAMDISK-SIZE",
                            f"ramdisk {len(img['ramdisk'])} bytes > 32 MiB "
                            "handoff ceiling (M32ei)",
                        )
                    try:
                        raw = decompress_ramdisk(img["ramdisk"])
                        android = is_android_ramdisk(cpio_entries(raw))
                    except Exception:
                        android = False
                check_cmdline(img["cmdline"], img["extra_cmdline"], hist, android)
                ik = extract_ikconfig(img["kernel"])
                if ik:
                    ikcfg = parse_config_text(ik)
                    check_config(
                        ikcfg,
                        f"{os.path.basename(path)}:IKCONFIG",
                        hist,
                        android=android,
                    )
                    cfg = cfg or ikcfg
                dtb = find_dtb(img["kernel"])
                if dtb:
                    try:
                        check_dtb(dtb, cfg, hist)
                    except ValueError as e:
                        fail("G1-DTB-APPEND", f"DTB parse failed: {e}")
                else:
                    fail(
                        "G1-DTB-APPEND",
                        "no appended DTB in kernel payload — lk2nd rejects with 'dtb not found' (M2)",
                    )
                if img["ramdisk"]:
                    check_ramdisk(img["ramdisk"], cfg)

    for w in warns:
        print(f"GATE WARN {w}", file=sys.stderr)
    if fails:
        for f in fails:
            print(f"GATE FAIL {f}", file=sys.stderr)
        print(
            f"GATE REJECT ({len(fails)} hard gate(s)). Not booting. "
            "See autodev_stack/BOOT_HARD_GATES.md. Override: TB8703_SKIP_BOOT_GATES=1",
            file=sys.stderr,
        )
        return GATE_REJECT
    print("GATE PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
