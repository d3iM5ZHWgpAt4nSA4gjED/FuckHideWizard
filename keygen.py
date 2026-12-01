#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""
HideWizard 注册机 / 激活信息生成器

支持版本：
  - 9.38
  - 9.39

两版的核心公式一致：

  1. 本地注册码格式：
       17 个字符，分为 A(5) + B(4) + C(4) + D(4)
       x = (98*A - 234) % 10000; x % 100 == 0 时 +23; x < 1000 时反复 *10
       y = (x + 198*C) % 10000; y % 100 == 0 时 +23; y < 1000 时反复 *10
       合法条件: B == x 且 D == y

  2. 在线激活：
       MCODE = 26 * atoi(serial[0:4])
       MCODE == 0 -> 12128
       MCODE > 99999 -> MCODE //= 10
       GET http://www.seapsoft.com/HideAll.asp?SNID=<serial>
           &MCODE=<MCODE>&EMAIL=<email>&FLAG=1&VER=<版本>

  3. 服务器成功条件：
       status >= 30 且 status == 13*MCODE - 5678

  4. 离线激活：
       HKCU\Software\U_HIDE\All
         HideSN, E_Mail, UT=0, NEEDRE=0
       HKCU\SOFTWARE\ODBC\HW_Update
         HW_CODE = normalize5((11*MCODE) ^ 0x607)

9.39 的版本号、URL 和 PE 布局与 9.38 不同；本脚本只生成激活数据，
URL 字符串和 PE CheckSum 的修改请使用 patch_url.py。

用法：
    python keygen.py                         # 默认 9.39
    python keygen.py --version 9.38 -n 5
    python keygen.py --version auto --exe ..\HideWizard\HideWizard.exe
    python keygen.py --email a@b.com --reg hw.reg
    python keygen.py --apply
    python keygen.py --check 17位序列号
"""

import argparse
import json
import random
import sys

REG_PATH_SN = r"Software\U_HIDE\All"
REG_PATH_HW = r"SOFTWARE\ODBC\HW_Update"
DEFAULT_VERSION = "9.39"

VERSION_PROFILES = {
    "9.38": {
        "version": "9.38",
        "activation_host": "http://www.seapsoft.com",
        "activation_path": "HideAll.asp?SNID",
        "buy_url": "https://www.seapsoft.com/buy.htm",
        "update_url": None,
        "welcome_url": None,
        "stats_url": "http://www.seapsoft.com/hideall_unreg36.asp?QUE=0&TONGJI=%d&U_VER=%.2f",
    },
    "9.39": {
        "version": "9.39",
        "activation_host": "http://www.seapsoft.com",
        "activation_path": "HideAll.asp?SNID",
        "buy_url": "https://www.seapsoft.com/buy.htm",
        "update_url": "https://www.seapsoft.com/cn/hw/update.htm",
        "welcome_url": "https://www.seapsoft.com/welcome939.html",
        "stats_url": "http://www.seapsoft.com/hideall_unreg36.asp?QUE=0&TONGJI=%d&U_VER=%.2f",
    },
}


def _atoi_prefix(text: str) -> int:
    """近似 C atoi：跳过前导空白，可选正负号，遇到非数字停止。"""
    i = 0
    while i < len(text) and text[i].isspace():
        i += 1
    sign = 1
    if i < len(text) and text[i] in "+-":
        if text[i] == "-":
            sign = -1
        i += 1
    value = 0
    while i < len(text) and "0" <= text[i] <= "9":
        value = value * 10 + (ord(text[i]) - ord("0"))
        i += 1
    return sign * value


def _c_mod(value: int, modulus: int) -> int:
    """C 的 %：余数符号与被除数相同。"""
    if modulus == 0:
        raise ZeroDivisionError
    quotient = abs(value) // abs(modulus)
    if (value < 0) != (modulus < 0):
        quotient = -quotient
    return value - quotient * modulus


def _normalize4(value: int) -> int:
    """复现四位校验值规范化。"""
    value = _c_mod(value, 10000)
    if _c_mod(value, 100) == 0:
        value += 23
    guard = 0
    while value < 1000:
        value *= 10
        guard += 1
        if guard > 32:
            raise ValueError("规范化过程中数值无法达到四位数")
    return value


def build_serial(a: int, c: int) -> str:
    """由 A(5 位) 与 C(4 位) 生成 17 字符注册码。"""
    if not (3 <= a <= 99999):
        raise ValueError("A 必须在 3..99999 之间；低值可能进入负数/溢出路径")
    if not (0 <= c <= 9999):
        raise ValueError("C 必须在 0..9999 之间")
    b = _normalize4(98 * a - 234)
    d = _normalize4(b + 198 * c)
    serial = f"{a:05d}{b:04d}{c:04d}{d:04d}"
    if not validate_serial(serial):
        raise AssertionError("内部错误：生成的注册码未通过本地校验")
    return serial


def validate_serial(serial: str, version: str = DEFAULT_VERSION) -> bool:
    """复现 9.38/9.39 的本地公式校验。

    二进制先检查长度 17，然后对四个分段使用 atoi 前缀解析。
    这里不额外要求 isdigit()，以贴近实际 C++ 行为。
    """
    if len(serial) != 17:
        return False
    a = _atoi_prefix(serial[0:5])
    b = _atoi_prefix(serial[5:9])
    c = _atoi_prefix(serial[9:13])
    d = _atoi_prefix(serial[13:17])
    try:
        x = _normalize4(98 * a - 234)
        y = _normalize4(x + 198 * c)
    except (ValueError, OverflowError):
        return False
    return b == x and d == y


def compute_mcode(serial: str) -> int:
    """MCODE = 26 * atoi(serial[0:4])，0 -> 12128，>99999 -> /10。"""
    mcode = 26 * _atoi_prefix(serial[0:4])
    if mcode == 0:
        mcode = 12128
    if mcode > 99999:
        mcode //= 10
    return mcode


def compute_hw_code(mcode: int) -> int:
    """HW_CODE = normalize5((11*MCODE) ^ 0x607)。"""
    value = (11 * mcode) ^ 0x607
    while value < 10000:
        value *= 10
    while value >= 100000:
        value //= 10
    return value


def expected_server_status(mcode: int) -> int:
    """合法在线激活响应状态：13*MCODE - 5678。"""
    return 13 * mcode - 5678


def _profile(version: str) -> dict:
    if version not in VERSION_PROFILES:
        raise ValueError(f"不支持版本 {version!r}，可选: {', '.join(VERSION_PROFILES)}")
    return VERSION_PROFILES[version]


def activation_info(serial: str, email: str = "user@example.com", version: str = DEFAULT_VERSION) -> dict:
    profile = _profile(version)
    mcode = compute_mcode(serial)
    request_url = (
        f"{profile['activation_host']}/{profile['activation_path']}"
        f"={serial}&MCODE={mcode}&EMAIL={email}&FLAG=1&VER={profile['version']}"
    )
    return {
        "version": profile["version"],
        "serial": serial,
        "email": email,
        "mcode": mcode,
        "expected_server_status": expected_server_status(mcode),
        "hw_code": compute_hw_code(mcode),
        "request_url": request_url,
        "buy_url": profile["buy_url"],
        "update_url": profile["update_url"],
        "welcome_url": profile["welcome_url"],
        "stats_url": profile["stats_url"],
    }


def detect_exe_version(path: str) -> str:
    """通过 PE 版本字符串粗略识别 9.38/9.39。"""
    with open(path, "rb") as f:
        data = f.read()

    markers = [
        ("9.3.9.0", "9.39"),
        ("9.3.8.0", "9.38"),
        ("9.39", "9.39"),
        ("9.38", "9.38"),
    ]
    for marker, version in markers:
        if marker.encode("utf-16le") in data:
            return version
    raise ValueError(f"无法从 {path} 识别 HideWizard 版本")


def _resolve_version(version: str, exe_path: str | None, parser: argparse.ArgumentParser) -> str:
    if version == "auto":
        if not exe_path:
            parser.error("--version auto 需要同时指定 --exe")
        try:
            return detect_exe_version(exe_path)
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
    if version not in VERSION_PROFILES:
        parser.error(f"不支持版本 {version!r}，可选: 9.38, 9.39, auto")
    return version


# ---------------------------------------------------------------------------
# 注册表写入 / .reg 文件生成
# ---------------------------------------------------------------------------

def apply_to_registry(serial: str, email: str, version: str = DEFAULT_VERSION) -> None:
    import winreg

    info = activation_info(serial, email, version)
    key = winreg.CreateKeyEx(
        winreg.HKEY_CURRENT_USER, REG_PATH_SN, 0, winreg.KEY_SET_VALUE
    )
    try:
        winreg.SetValueEx(key, "HideSN", 0, winreg.REG_SZ, serial)
        winreg.SetValueEx(key, "E_Mail", 0, winreg.REG_SZ, email)
        winreg.SetValueEx(key, "UT", 0, winreg.REG_DWORD, 0)
        winreg.SetValueEx(key, "NEEDRE", 0, winreg.REG_DWORD, 0)
    finally:
        winreg.CloseKey(key)

    key = winreg.CreateKeyEx(
        winreg.HKEY_CURRENT_USER, REG_PATH_HW, 0, winreg.KEY_SET_VALUE
    )
    try:
        winreg.SetValueEx(key, "HW_CODE", 0, winreg.REG_DWORD, info["hw_code"])
    finally:
        winreg.CloseKey(key)


def write_reg_file(path: str, serial: str, email: str, version: str = DEFAULT_VERSION) -> None:
    info = activation_info(serial, email, version)
    content = (
        "Windows Registry Editor Version 5.00\r\n"
        "\r\n"
        f"[HKEY_CURRENT_USER\\{REG_PATH_SN}]\r\n"
        f"\"HideSN\"=\"{serial}\"\r\n"
        f"\"E_Mail\"=\"{email}\"\r\n"
        "\"UT\"=dword:00000000\r\n"
        "\"NEEDRE\"=dword:00000000\r\n"
        "\r\n"
        f"[HKEY_CURRENT_USER\\{REG_PATH_HW}]\r\n"
        f"\"HW_CODE\"=dword:{info['hw_code']:08x}\r\n"
    )
    with open(path, "wb") as f:
        f.write(b"\xff\xfe")  # UTF-16LE BOM
        f.write(content.encode("utf-16-le"))


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="HideWizard 9.38 / 9.39 注册机（本地算法 + 离线激活）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-n", "--count", type=int, default=1, help="生成数量，默认 1")
    parser.add_argument("--email", default="user@example.com", help="注册邮箱")
    parser.add_argument("--a", type=int, help="手动指定 A 字段（5 位，至少为 3）")
    parser.add_argument("--c", type=int, help="手动指定 C 字段（4 位）")
    parser.add_argument("--seed", type=int, help="随机种子")
    parser.add_argument(
        "--version",
        default=DEFAULT_VERSION,
        choices=("9.38", "9.39", "auto"),
        help="目标版本；默认 9.39，auto 时需配合 --exe",
    )
    parser.add_argument("--exe", metavar="FILE", help="用于 --version auto 的 HideWizard.exe")
    parser.add_argument("--apply", action="store_true", help="写入当前用户注册表")
    parser.add_argument("--reg", metavar="FILE", help="生成 .reg 注册表文件")
    parser.add_argument("--check", metavar="SERIAL", help="校验已有注册码")
    parser.add_argument("--json", action="store_true", help="以 JSON 输出")
    args = parser.parse_args(argv)

    version = _resolve_version(args.version, args.exe, parser)

    if args.check:
        ok = validate_serial(args.check, version)
        info = activation_info(args.check, args.email, version) if ok else None
        if args.json:
            print(json.dumps({"version": version, "valid": ok, "info": info}, ensure_ascii=False, indent=2))
        else:
            print(f"版本: {version}")
            print(f"注册码: {args.check}")
            print(f"客户端校验: {'通过' if ok else '失败'}")
            if info:
                print(f"MCODE: {info['mcode']}")
                print(f"服务器应返回状态: {info['expected_server_status']}")
                print(f"HW_CODE: {info['hw_code']}")
        return 0 if ok else 1

    if args.seed is not None:
        random.seed(args.seed)

    if args.count < 1:
        parser.error("--count 必须 >= 1")

    results = []
    for _ in range(args.count):
        a = args.a if args.a is not None else random.randint(10000, 99999)
        c = args.c if args.c is not None else random.randint(0, 9999)
        serial = build_serial(a, c)
        results.append(activation_info(serial, args.email, version))

    if args.apply:
        if len(results) > 1:
            parser.error("--apply 只能与单个注册码一起使用")
        if sys.platform != "win32":
            parser.error("--apply 仅支持 Windows")
        apply_to_registry(results[0]["serial"], args.email, version)
        print(f"已写入注册表: {REG_PATH_SN} / {REG_PATH_HW}", file=sys.stderr)

    if args.reg:
        if len(results) > 1:
            parser.error("--reg 只能与单个注册码一起使用")
        write_reg_file(args.reg, results[0]["serial"], args.email, version)
        print(f"已生成注册表文件: {args.reg}", file=sys.stderr)

    if args.json:
        print(json.dumps(results, ensure_ascii=False, indent=2))
    else:
        for info in results:
            print("=" * 60)
            print(f"版本           : {info['version']}")
            print(f"注册码 (17 位) : {info['serial']}")
            print(f"电子邮箱       : {info['email']}")
            print(f"MCODE          : {info['mcode']}")
            print(f"服务器应返回   : {info['expected_server_status']}")
            print(f"HW_CODE        : {info['hw_code']}")
            print(f"激活请求       : {info['request_url']}")
        if not args.apply:
            print("=" * 60)
            print("提示：GUI 中的“激活注册码”仍需服务器返回上述状态字；")
            print("      离线激活可使用 --apply 或 --reg 直接写入 HideSN 与 HW_CODE。")

    return 0


if __name__ == "__main__":
    sys.exit(main())
