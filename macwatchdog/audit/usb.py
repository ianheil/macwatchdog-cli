"""Connected USB device inventory via IORegistry (system_profiler fallback).

Uses ``ioreg -p IOUSB`` as primary source because ``system_profiler SPUSBDataType``
returns empty data on macOS 15+ in some configurations.

Detection layers:
  1. Name-based: known attack tool product/vendor strings → KNOWN_ATTACK_TOOL (HIGH)
  2. VID-based: registered programmable MCU vendor IDs → PROGRAMMABLE_MCU (MEDIUM)
  3. Heuristic: unknown VID + HID class/name pattern → SUSPICIOUS_HID (MEDIUM)

Severity impact:
  - Any KNOWN_ATTACK_TOOL → severity HIGH (score cap 65, AT RISK)
  - Any PROGRAMMABLE_MCU or SUSPICIOUS_HID → severity MEDIUM (−10 pts)
  - All other external devices → severity INFO (informational, no score impact)
"""

from __future__ import annotations

import re
from ..proc import run
from ..result import CheckResult
from ..severity import Severity


# Vendor IDs for programmable microcontrollers that can emulate HID devices.
# V-USB (0x16C0, 0x1781) is the most common runtime VID for ATtiny-based
# HID attack tools (DigiSpark, etc.) — separate from the 0x16D0 bootloader VID.
_PROG_VIDS = {
    0x0483,  # STMicroelectronics
    0x03eb,  # Atmel Corp / Microchip (DFU bootloader)
    0x04b4,  # Cypress Semiconductor
    0x04d8,  # Microchip Technology
    0x0d28,  # Arm Mbed
    0x16c0,  # Van Hooijdonk / VOTI — V-USB default (DigiSpark HID sketch runtime)
    0x16d0,  # Digistump / MCS Electronics (DigiSpark bootloader)
    0x1781,  # Objective Development — V-USB legacy
    0x1b4f,  # SparkFun Electronics
    0x1fc9,  # NXP Semiconductors
    0x1209,  # pid.codes (open-source community PIDs)
    0x239a,  # Adafruit / CircuitPython (ESP32 boards)
    0x2341,  # Arduino
    0x26ba,  # PJRC (Teensy)
    0x2b04,  # Particle
    0x2e8a,  # Raspberry Pi (RP2040/RP2350)
    0x303a,  # Espressif Systems (native ESP32 USB VID)
}

# Vendor IDs for hardware security keys (trusted, shown as positive signal)
_SECKEY_VIDS = {
    0x1050,  # Yubico
    0x096e,  # Feitian Technologies
    0x20a0,  # Clay Logic (CanoKey)
    0x2c97,  # Ledger
    0x1d50,  # OpenMoko (OnlyKey, etc.)
}

# Trusted hardware vendor IDs — Apple devices, known keyboards, etc.
_TRUSTED_VIDS = {
    0x05ac,  # Apple Inc.
    0x046d,  # Logitech
    0x045e,  # Microsoft
    0x04f2,  # Chicony (Apple OEM keyboards)
    0x05c6,  # Qualcomm
    0x0bda,  # Realtek
}

# Product/vendor name substrings that identify known USB attack tools.
# Matched case-insensitively against both product name and vendor string.
_ATTACK_TOOL_PATTERNS = {
    "rubber ducky",
    "bash bunny",
    "lan turtle",
    "key croc",
    "packet squirrel",
    "wifi pineapple",
    "o.mg",
    "omg cable",
    "malduino",
    "wifi duck",
    "usb ninja",
    "cjmcu",         # popular Rubber Ducky clone
    "chameleonmini",
    "GreatFET",
    "hackrf",
    "proxmark",
}

# Name patterns that strongly suggest a programmable / HID-capable MCU
# even without a known VID (covers firmware that overrides vendor strings)
_PROG_NAME_PATTERNS = {
    "attiny",
    "digispark",
    "arduino",
    "teensy",
    "pico",
    "circuitpython",
    "micropython",
    "flipper",       # Flipper Zero — legitimate but HID-capable
    "esp32",
    "esp8266",
    "stm32",
    "bluepill",
}

_HUB_CLASS = 9
_HID_CLASS  = 3


def _device_type(vid: int, pid: int, name: str, vendor: str, dev_class: int) -> str:
    """Return a type tag for display and severity routing."""
    name_l   = name.lower()
    vendor_l = vendor.lower()
    combined = f"{name_l} {vendor_l}"

    # Layer 1 — known attack tool by name
    if any(p in combined for p in _ATTACK_TOOL_PATTERNS):
        return "Known Attack Tool"

    # Layer 2 — VID is a known security key
    if vid in _SECKEY_VIDS:
        return "Security Key"

    # Layer 3 — VID is a known programmable MCU vendor
    if vid in _PROG_VIDS:
        return "Programmable MCU"

    # Layer 4 — name matches MCU / programmable board pattern
    if any(p in name_l for p in _PROG_NAME_PATTERNS):
        return "Programmable MCU"

    # Layer 5 — hub
    if dev_class == _HUB_CLASS or "hub" in name_l:
        return "Hub"

    # Layer 6 — unknown VID + presenting as HID → suspicious
    if vid not in _TRUSTED_VIDS and dev_class == _HID_CLASS:
        return "Suspicious HID"

    if "keyboard" in name_l or "mouse" in name_l or "trackpad" in name_l:
        return "Input Device"
    if "audio" in name_l or "headset" in name_l or "microphone" in name_l:
        return "Audio"
    if "storage" in name_l or "disk" in name_l or "flash" in name_l:
        return "Storage"
    if "adapter" in name_l or "dongle" in name_l:
        return "Adapter"
    return "USB Device"


def _parse_ioreg(output: str) -> list[dict]:
    """Parse ``ioreg -p IOUSB -w0 -l`` output.

    ioreg decorates tree lines with pipe characters (e.g. ``  |       +-o``),
    so the split regex must consume them — ``\\s*`` alone is not enough.
    """
    devices: list[dict] = []
    seen: set[tuple] = set()

    for block in re.split(r'\n[| ]*\+-o ', output):
        if "IOUSBHostDevice" not in block:
            continue

        def get_str(key: str) -> str:
            m = re.search(r'"' + re.escape(key) + r'"\s*=\s*"([^"]*)"', block)
            return m.group(1).strip() if m else ""

        def get_int(key: str) -> int:
            m = re.search(r'"' + re.escape(key) + r'"\s*=\s*(\d+)', block)
            return int(m.group(1)) if m else 0

        product = get_str("USB Product Name") or get_str("kUSBProductString")
        if not product:
            continue
        if get_str("Built-in").lower() == "yes":
            continue

        vid = get_int("idVendor")
        pid = get_int("idProduct")
        dedup_key = (product, vid, pid)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        vendor    = get_str("USB Vendor Name") or get_str("kUSBVendorString")
        serial    = get_str("USB Serial Number") or get_str("kUSBSerialNumberString")
        dev_class = get_int("bDeviceClass")

        devices.append({
            "name":   product,
            "vendor": vendor,
            "vid":    vid,
            "pid":    pid,
            "serial": serial,
            "class":  dev_class,
            "type":   _device_type(vid, pid, product, vendor, dev_class),
        })

    return devices


def _parse_system_profiler(output: str) -> list[dict]:
    """Fallback: parse ``system_profiler SPUSBDataType`` text output."""
    raw: list[dict[str, str]] = []
    current: dict[str, str] | None = None

    for raw_line in output.splitlines():
        stripped = raw_line.strip()
        indent   = len(raw_line) - len(raw_line.lstrip())
        if not stripped:
            continue
        if stripped.endswith(":") and indent <= 6 and "Product ID" not in stripped:
            if current and current.get("Product ID"):
                raw.append(current)
            current = {"Name": stripped.rstrip(":")}
            continue
        if ":" in stripped and current is not None:
            key, _, value = stripped.partition(":")
            current[key.strip()] = value.strip()

    if current and current.get("Product ID"):
        raw.append(current)

    devices = []
    for d in raw:
        if d.get("Built-in", "No").lower() == "yes":
            continue
        try:
            vid = int(d.get("Vendor ID", "0x0").split()[0], 16)
        except (ValueError, IndexError):
            vid = 0
        try:
            pid = int(d.get("Product ID", "0x0").split()[0], 16)
        except (ValueError, IndexError):
            pid = 0
        name = d.get("Name", "Unknown")
        devices.append({
            "name":   name,
            "vendor": d.get("Manufacturer", ""),
            "vid":    vid,
            "pid":    pid,
            "serial": d.get("Serial Number", ""),
            "class":  0,
            "type":   _device_type(vid, pid, name, d.get("Manufacturer", ""), 0),
        })

    return devices


def _format(d: dict) -> str:
    vid_str = f"VID:0x{d['vid']:04x}" if d["vid"] else ""
    parts = [d["name"]]
    if d.get("vendor"):
        parts.append(d["vendor"])
    if vid_str:
        parts.append(vid_str)
    parts.append(f"[{d['type']}]")
    if d.get("serial"):
        parts.append(f"S/N:{d['serial']}")
    return " | ".join(parts)


def check_usb() -> CheckResult:
    ioreg = run(["ioreg", "-p", "IOUSB", "-w0", "-l"], timeout=20)

    devices: list[dict] = []
    if not ioreg.missing and not ioreg.timed_out and ioreg.stdout.strip():
        devices = _parse_ioreg(ioreg.stdout)

    if not devices:
        sp = run(["system_profiler", "SPUSBDataType"], timeout=20)
        if not sp.missing and not sp.timed_out:
            devices = _parse_system_profiler(sp.stdout)

    if ioreg.missing:
        return CheckResult(
            label="Connected USB Devices",
            status="UNKNOWN",
            severity=Severity.LOW,
            info=["`ioreg` not available."],
        )
    if ioreg.timed_out:
        return CheckResult(
            label="Connected USB Devices",
            status="UNKNOWN",
            severity=Severity.LOW,
            info=["USB enumeration timed out — a device may be misbehaving."],
        )
    if not devices:
        return CheckResult(
            label="Connected USB Devices",
            status="OK",
            severity=Severity.OK,
            info="No external USB devices detected.",
        )

    has_attack = any(d["type"] == "Known Attack Tool" for d in devices)
    has_hid    = any(d["type"] in ("Programmable MCU", "Suspicious HID") for d in devices)

    if has_attack:
        severity = Severity.HIGH
        status   = "ALERT"
        tip = (
            "A known USB attack tool is connected. These devices inject keystrokes, "
            "exfiltrate data, or impersonate trusted hardware. Disconnect immediately "
            "unless this is an authorised penetration testing device."
        )
    elif has_hid:
        severity = Severity.MEDIUM
        status   = "ALERT"
        tip = (
            "One or more programmable USB devices are connected. These can be "
            "reflashed to emulate a keyboard or inject keystrokes (BadUSB attack). "
            "Only connect hardware you own and trust."
        )
    else:
        severity = Severity.INFO
        status   = "INFO"
        tip = (
            "Only connect USB devices you recognise. Unknown devices can be used "
            "for data exfiltration or HID injection attacks."
        )

    _FLAGGED_TYPES = {"Known Attack Tool", "Programmable MCU", "Suspicious HID"}
    flagged = [d for d in devices if d["type"] in _FLAGGED_TYPES]
    other   = [d for d in devices if d["type"] not in _FLAGGED_TYPES]

    info: list[str] = []
    if flagged and other:
        info.append("# Flagged")
        info.extend("! " + _format(d) for d in flagged)
        info.append("# Other devices")
        info.extend(_format(d) for d in other)
    elif flagged:
        info.extend("! " + _format(d) for d in flagged)
    else:
        info.extend(_format(d) for d in other)

    return CheckResult(
        label="Connected USB Devices",
        status=status,
        severity=severity,
        info=info,
        tip=tip,
    )
