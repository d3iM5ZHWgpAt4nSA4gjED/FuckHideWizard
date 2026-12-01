#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
HideWizard 激活 URL 重定向补丁（9.38 / 9.39）

程序运行时用：
    host + "/" + path + "=" + SNID + "&MCODE=..." +
    "&EMAIL=..." + "&FLAG=..." + "&VER=<版本>"
拼接激活/复查 URL。

9.39 的参数：
    host: 文件偏移 0x34FE00，UTF-16LE，槽位 0x30
    path: 文件偏移 0x34FE30，UTF-16LE，槽位 0x30
    PE CheckSum 字段: 0x170

9.38 的参数：
    host: 文件偏移 0x99A18，槽位 0x30
    path: 文件偏移 0x999B8，槽位 0x28
    PE CheckSum 字段: 0x158

本脚本默认自动识别版本，并在修改后重算 PE CheckSum。默认只生成副本，
不修改原文件；--in-place 才会覆盖输入文件。

用法：
    python patch_url.py --input ..\HideWizard\HideWizard.exe --host http://127.0.0.1:8080
    python patch_url.py --version 9.39 --input ..\HideWizard\HideWizard.exe \
        --host http://127.0.0.1:9 --path HideAll.asp?SNID \
        --out ..\HideWizard\HideWizard_939_patched.exe
    python patch_url.py --version auto --input ..\HideWizard\HideWizard.exe --dry-run
"""

import argparse
import os
import struct
import sys

HOST = "http://www.seapsoft.com"
PATH = "HideAll.asp?SNID"

PROFILES = {
    "9.38": {
        "host_off": 0x99A18,
        "host_slot": 0x30,
        "path_off": 0x999B8,
        "path_slot": 0x28,
    },
    "9.39": {
        "host_off": 0x34FE00,
        "host_slot": 0x30,
        "path_off": 0x34FE30,
        "path_slot": 0x30,
    },
}


def pe_checksum_offset(data: bytes) -> int:
    """返回 PE OptionalHeader.CheckSum 的文件绝对偏移。"""
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("不是有效的 MZ/PE 文件")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\0\0":
        raise ValueError("找不到 PE 头")
    optional = pe_off + 24
    if optional + 2 > len(data):
        raise ValueError("PE OptionalHeader 被截断")
    magic = struct.unpack_from("<H", data, optional)[0]
    if magic not in (0x10B, 0x20B):
        raise ValueError(f"未知 PE OptionalHeader magic: {magic:#x}")
    off = optional + 0x40
    if off + 4 > len(data):
        raise ValueError("PE CheckSum 字段超出文件")
    return off


def pe_checksum(data: bytes, checksum_off: int | None = None) -> int:
    """复现 imagehlp!CheckSumMappedFile：CheckSum 字段按 0 计算。"""
    buf = bytearray(data)
    if checksum_off is None:
        checksum_off = pe_checksum_offset(buf)
    struct.pack_into("<I", buf, checksum_off, 0)

    checksum = 0
    dwords = len(buf) // 4
    for i in range(dwords):
        checksum += struct.unpack_from("<I", buf, i * 4)[0]
        checksum = (checksum & 0xFFFF) + (checksum >> 16)

    rem = len(buf) % 4
    if rem:
        tail = bytes(buf[dwords * 4:]) + b"\x00" * (4 - rem)
        checksum += struct.unpack("<I", tail)[0]
        checksum = (checksum & 0xFFFF) + (checksum >> 16)

    checksum = (checksum & 0xFFFF) + (checksum >> 16)
    checksum += len(buf)
    return checksum & 0xFFFFFFFF


def detect_version(data: bytes) -> str:
    """优先按 PE 版本字符串识别，其次按已知字符串位置识别。"""
    markers = [
        ("9.3.9.0", "9.39"),
        ("9.3.8.0", "9.38"),
        ("9.39", "9.39"),
        ("9.38", "9.38"),
    ]
    for marker, version in markers:
        if marker.encode("utf-16le") in data:
            return version

    for version, profile in PROFILES.items():
        try:
            host = data[profile["host_off"]:profile["host_off"] + profile["host_slot"]]
            if host.decode("utf-16le", errors="ignore").split("\x00", 1)[0] == HOST:
                return version
        except Exception:
            continue
    raise ValueError("无法识别版本；请用 --version 9.38 或 --version 9.39 明确指定")


def patch_string(data: bytearray, offset: int, slot: int, text: str, label: str) -> None:
    raw = text.encode("utf-16-le") + b"\x00\x00"
    if len(raw) > slot:
        max_chars = (slot // 2) - 1
        raise SystemExit(
            f"{label} 过长：{text!r} 需要 {len(raw)} 字节，槽位 {slot} 字节"
            f"（最多 {max_chars} 个 UTF-16 字符）"
        )
    data[offset:offset + slot] = raw + b"\x00" * (slot - len(raw))


def validate_layout(data: bytes, version: str) -> None:
    profile = PROFILES[version]
    for label, key_off, key_slot, expected in (
        ("host", "host_off", "host_slot", HOST),
        ("path", "path_off", "path_slot", PATH),
    ):
        off = profile[key_off]
        slot = profile[key_slot]
        if off + slot > len(data):
            raise ValueError(f"{version} 的 {label} 槽位超出文件")
        text = data[off:off + slot].decode("utf-16le", errors="ignore").split("\x00", 1)[0]
        if text != expected:
            raise ValueError(
                f"{version} 的 {label} 校验失败：偏移 0x{off:X} 处实际为 {text!r}，"
                f"期望 {expected!r}；可能不是对应版本或文件已修改"
            )


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="重定向 HideWizard 9.38/9.39 激活 URL 并修复 PE 校验和"
    )
    parser.add_argument("--input", default=os.path.join("software", "HideWizard.exe"),
                        help="输入 EXE，默认 software/HideWizard.exe")
    parser.add_argument("--out", default=os.path.join("software", "HideWizard_patched.exe"),
                        help="输出 EXE，默认 software/HideWizard_patched.exe")
    parser.add_argument("--version", default="auto", choices=("auto", "9.38", "9.39"),
                        help="目标版本；默认自动识别")
    parser.add_argument("--host", help='新 host，例如 "http://127.0.0.1:8080"')
    parser.add_argument("--path", help='新 path，例如 "HideAll.asp?SNID"（不含开头的 "/"）')
    parser.add_argument("--in-place", action="store_true", help="直接覆盖输入文件")
    parser.add_argument("--dry-run", action="store_true", help="只显示将要修改的内容，不写文件")
    args = parser.parse_args(argv)

    if not args.host and not args.path:
        parser.error("至少指定 --host 或 --path")

    with open(args.input, "rb") as f:
        original = f.read()
    data = bytearray(original)

    try:
        version = detect_version(data) if args.version == "auto" else args.version
        if version not in PROFILES:
            raise ValueError(f"不支持版本 {version!r}")
        validate_layout(data, version)
        checksum_off = pe_checksum_offset(data)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))

    profile = PROFILES[version]
    old_checksum = struct.unpack_from("<I", data, checksum_off)[0]
    print(f"版本: {version}")
    print(f"PE CheckSum 字段: 0x{checksum_off:X}")
    try:
        actual_old_checksum = pe_checksum(data, checksum_off)
    except (ValueError, struct.error) as exc:
        parser.error(f"原文件 PE 校验和计算失败: {exc}")
    if actual_old_checksum != old_checksum:
        print(
            f"警告：原文件 PE 校验和与实算值不一致 "
            f"(头部 0x{old_checksum:08X}, 实算 0x{actual_old_checksum:08X})，继续处理",
            file=sys.stderr,
        )

    if args.host:
        patch_string(data, profile["host_off"], profile["host_slot"], args.host, "host")
        print(f"host -> {args.host!r} @ 文件偏移 0x{profile['host_off']:X}")
    if args.path:
        patch_string(data, profile["path_off"], profile["path_slot"], args.path, "path")
        print(f"path -> {args.path!r} @ 文件偏移 0x{profile['path_off']:X}")

    if args.dry_run:
        print("dry-run：未写出文件")
        return 0

    new_checksum = pe_checksum(data, checksum_off)
    struct.pack_into("<I", data, checksum_off, new_checksum)
    print(f"PE 校验和: 0x{old_checksum:08X} -> 0x{new_checksum:08X}")

    out = args.input if args.in_place else args.out
    if args.in_place:
        print("警告：正在覆盖原文件", file=sys.stderr)
    with open(out, "wb") as f:
        f.write(data)
    print(f"已写出: {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
