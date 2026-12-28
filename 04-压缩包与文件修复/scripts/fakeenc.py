# -*- coding: utf-8 -*-
"""
fakeenc.py -- 伪加密判定与清除（ZIP / RAR4 / RAR5 / 7Z）。

为什么需要
==========
CTF 里「这个压缩包要密码」十次有八次是假的：出题人只是把加密标志位改了，
数据本身根本没加密。判定方法很简单 —— 看「加密标志位」和「数据区」是否
自相矛盾：

  ZIP：通用位标记 bit0 声称加密，但数据区仍是明文 deflate 流，
       或者本地头说加密而中央目录说没加密（两者不一致 = 伪加密）。
  RAR4：文件头 flag 位 0x0004 声称加密（LHD_PASSWORD），但把标志位清零
       并重算头部 CRC16 后，7-Zip 用空密码就能校验通过 → 伪加密。
  RAR5 / 7Z：用 7-Zip 的 `l -slt` 看 Encrypted 标记，再用空密码 `t`
       测试：标记加密但空密码通过 = 伪加密；要求密码/校验失败 = 真加密。
  GZIP / BZIP2 / XZ / TAR：这些格式本身没有密码/伪加密标志位，直接报未加密。

用法
====
    python -X utf8 fakeenc.py 可疑.zip              # 判定
    python -X utf8 fakeenc.py 可疑.zip -o 明文.zip  # 清除伪加密并另存
    python -X utf8 fakeenc.py 可疑.rar -o 明文.rar  # 仅 RAR4 伪加密可自动修复
    python -X utf8 fakeenc.py 可疑.7z               # 7z 只判定，不修复

已知限制
========
    * 真加密（数据区确实是密文）无法破解，只报告；
    * ZIP 的 AES 加密（method 99）不处理；
    * RAR5 / 7Z 只做判定，不自动改标志位（结构复杂，改了容易彻底坏掉）；
      RAR4 只处理文件头 0x0004 标志位造假的情况。
    * RAR5 / 7Z 的判断依赖 7-Zip（优先用工具箱自带的 7z.exe）。
"""

import argparse
import binascii
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

LOCAL_SIG = b"PK\x03\x04"
CEN_SIG = b"PK\x01\x02"
EOCD_SIG = b"PK\x05\x06"
RAR4_SIG = b"Rar!\x1a\x07\x00"
RAR5_SIG = b"Rar!\x1a\x07\x01\x00"
SEVENZ_SIG = b"7z\xbc\xaf'\x1c"
GZIP_SIG = b"\x1f\x8b"
BZIP2_SIG = b"BZh"
XZ_SIG = b"\xfd7zXZ\x00"


def u16(blob, off):
    return struct.unpack("<H", blob[off:off + 2])[0]


def u32(blob, off):
    return struct.unpack("<I", blob[off:off + 4])[0]


def parse_zip(blob):
    """返回 (entries, eocd)，entries 是 [(name, lho, flags_local, flags_central, method, crc, csize, usize)]。"""
    pos = blob.rfind(EOCD_SIG)
    if pos < 0 or pos + 22 > len(blob):
        return None, None
    total = u16(blob, pos + 10)
    cd_size = u32(blob, pos + 12)
    cd_off = u32(blob, pos + 16)
    eocd = (pos, total, cd_size, cd_off)

    entries = []
    p = cd_off
    while p + 46 <= len(blob) and blob[p:p + 4] == CEN_SIG:
        f_central = u16(blob, p + 8)
        method = u16(blob, p + 10)
        crc = u32(blob, p + 16)
        csize = u32(blob, p + 20)
        usize = u32(blob, p + 24)
        nlen = u16(blob, p + 28)
        elen = u16(blob, p + 30)
        clen = u16(blob, p + 32)
        lho = u32(blob, p + 42)
        name = blob[p + 46:p + 46 + nlen].decode("utf-8", "replace")
        f_local = u16(blob, lho + 6) if blob[lho:lho + 4] == LOCAL_SIG else -1
        entries.append((name, lho, f_local, f_central, method, crc, csize, usize))
        p += 46 + nlen + elen + clen
    return entries, eocd


def data_off(blob, lho):
    nlen = u16(blob, lho + 26)
    elen = u16(blob, lho + 28)
    return lho + 30 + nlen + elen


def try_plain_deflate(blob, lho, csize):
    """尝试按「明文 deflate」解压。能解出来就说明数据其实没加密。"""
    off = data_off(blob, lho)
    raw = blob[off:off + csize]
    if not raw:
        return None
    for wbits in (-15, 15, 47):
        try:
            dec = zlib.decompressobj(wbits)
            out = dec.decompress(raw)
            if out and len(dec.unused_data) < len(raw):
                return out
        except zlib.error:
            continue
    return None


def diagnose_zip(blob):
    """返回 (verdict, details)。verdict: 'fake' / 'real' / 'mixed' / 'clean' / 'unknown'。"""
    entries, eocd = parse_zip(blob)
    if entries is None:
        return "unknown", ["找不到中央目录，无法判定（先用 zipfix.py 重建）"]

    fake, real, clean = [], [], []
    for name, lho, f_local, f_central, method, crc, csize, usize in entries:
        enc_local = bool(f_local & 0x1) if f_local >= 0 else False
        enc_central = bool(f_central & 0x1)

        if not enc_local and not enc_central:
            clean.append(name)
            continue

        # 声称加密，验证数据区
        plain = try_plain_deflate(blob, lho, csize)
        if plain is not None:
            fake.append((name, "数据区可正常解压，说明只是标志位造假"))
            continue

        # 数据解不开，再看标志位是否自相矛盾
        if enc_local != enc_central:
            fake.append((name, "本地头与中央目录的加密标志不一致（%s / %s）"
                         % (enc_local, enc_central)))
            continue

        # 尝试用任意密码解（伪加密的另一个特征：ZIP 传统加密的
        # 12 字节加密头之后应该是密文，但伪加密这里仍是明文流）
        off = data_off(blob, lho)
        raw = blob[off:off + csize]
        if len(raw) > 12:
            try:
                dec = zlib.decompressobj(-15)
                out = dec.decompress(raw[12:])
                if out:
                    fake.append((name, "跳过 12 字节加密头后可解压（典型伪加密）"))
                    continue
            except zlib.error:
                pass
        real.append(name)

    details = []
    if fake:
        details.append("疑似伪加密：%d 个" % len(fake))
        for n, why in fake:
            details.append("  - %s：%s" % (n, why))
    if real:
        details.append("真加密：%d 个" % len(real))
        for n in real:
            details.append("  - %s：数据区确实是密文，需要密码" % n)
    if clean:
        details.append("未加密：%d 个" % len(clean))

    if fake and real:
        verdict = "mixed"
    elif fake:
        verdict = "fake"
    elif real:
        verdict = "real"
    elif clean:
        verdict = "clean"
    else:
        verdict = "unknown"
    return verdict, details


def clear_zip_flags(blob):
    """把所有条目的加密标志位清零，返回新字节。只改标志位，不动数据。"""
    out = bytearray(blob)
    # 中央目录条目
    p = 0
    while True:
        p = blob.find(CEN_SIG, p)
        if p < 0:
            break
        flags = u16(blob, p + 8)
        struct.pack_into("<H", out, p + 8, flags & ~0x1)
        p += 4
    # 本地文件头
    p = 0
    while True:
        p = blob.find(LOCAL_SIG, p)
        if p < 0:
            break
        flags = u16(blob, p + 6)
        struct.pack_into("<H", out, p + 6, flags & ~0x1)
        p += 4
    return bytes(out)


# ==================================================================== 7-Zip 辅助

def find_7z():
    """找可用的 7z.exe：环境变量 -> 工具箱自带 -> 系统安装 -> PATH。"""
    candidates = []
    env = os.environ.get("MISCBOX_7Z")
    if env:
        candidates.append(env)
    try:
        here = Path(__file__).resolve()
        # scripts/fakeenc.py -> scripts -> 04-压缩包与文件修复 -> 杂项工具
        candidates.append(str(here.parents[2] / "CTF-tools" / "7zip" / "7z.exe"))
    except (IndexError, OSError):
        pass
    candidates.append(r"C:\Program Files\7-Zip\7z.exe")
    candidates.append(r"D:\杂项工具\CTF-tools\7zip\7z.exe")
    for name in ("7z", "7za"):
        found = shutil.which(name)
        if found:
            candidates.append(found)
    for c in candidates:
        if c and Path(c).is_file():
            return str(c)
    return None


def run_7z(seven, args, timeout=30):
    """跑 7z，返回 (returncode, 合并后的文本)。失败返回 (None, 错误文本)。"""
    try:
        proc = subprocess.run(
            [seven, "-sccUTF-8"] + list(args),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, "7z 调用失败：%s" % exc
    return proc.returncode, proc.stdout.decode("utf-8", "replace")


def _first_error_line(text):
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        if ("ERROR" in s or "Cannot open" in s or "Wrong password" in s
                or "Enter password" in s):
            return s
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    return lines[-1] if lines else "（7-Zip 没有输出错误信息）"


def diagnose_with_7z(path, label):
    """用 7-Zip 判断 RAR5 / 7Z 是伪加密还是真加密。返回 (verdict, details)。"""
    seven = find_7z()
    if not seven:
        return "unknown", [
            "%s：需要 7z.exe 判断加密状态，但本机没找到 7-Zip" % label,
            "可运行环境自检或安装 7-Zip 后再试。",
        ]
    rc, out = run_7z(seven, ["l", "-slt", "-p", str(path)])
    if rc != 0:
        low = out.lower()
        if ("wrong password" in low or "enter password" in low
                or "cannot open encrypted archive" in low):
            return "real", [
                "%s：7-Zip 列出内容时要求密码（文件列表/头部本身被加密）" % label,
                "这属于真加密；可用 7z2john 提取哈希后交给 john / hashcat / ARCHPR。",
            ]
        return "unknown", ["%s：7-Zip 无法列出内容：%s"
                           % (label, _first_error_line(out))]

    enc_plus = 0
    enc_minus = 0
    for line in out.splitlines():
        s = line.strip()
        if s == "Encrypted = +":
            enc_plus += 1
        elif s == "Encrypted = -":
            enc_minus += 1
    if enc_plus == 0:
        return "clean", ["%s：7-Zip 列出 %d 个条目，均未加密（Encrypted = -）"
                         % (label, enc_minus)]

    # 有条目标记加密，再用空密码测试：能通过说明只是标志位/元数据造假
    trc, tout = run_7z(seven, ["t", "-p", str(path)])
    if trc == 0:
        return "fake", [
            "%s：7-Zip 列出 %d 个条目标记加密（Encrypted = +），但空密码完整性测试通过"
            % (label, enc_plus),
            "加密标记与实际数据不一致，疑似伪加密。",
        ]
    low = tout.lower()
    if "wrong password" in low or "encrypted" in low or "data error" in low:
        return "real", [
            "%s：%d 个条目标记加密，空密码完整性测试失败（Wrong password / Data Error）"
            % (label, enc_plus),
            "数据区确实是密文，属于真加密；可用 john / hashcat / ARCHPR。",
        ]
    return "unknown", ["%s：有 %d 个加密条目，但 7-Zip 测试失败原因不明确：%s"
                       % (label, enc_plus, _first_error_line(tout))]


# ==================================================================== RAR4

def parse_rar4(blob):
    """解析 RAR4 的块结构，返回 (file_entries, header_encrypted)。

    file_entries: [{name, header_off, header_size, flags, pack_size, data_off}]
    RAR4 文件头的加密标志是 HEAD_FLAGS 的 0x0004（LHD_PASSWORD）。
    """
    entries = []
    header_encrypted = False
    # 主头在签名后 7 字节处：HEAD_CRC(2) HEAD_TYPE(1) HEAD_FLAGS(2) HEAD_SIZE(2)...
    if len(blob) >= 14 and blob[9] == 0x73 and (u16(blob, 10) & 0x0100):
        header_encrypted = True
    pos = 7
    n = len(blob)
    guard = 0
    while pos + 7 <= n and guard < 200000:
        guard += 1
        hpos = pos
        htype = blob[pos + 2]
        hflags = u16(blob, pos + 3)
        hsize = u16(blob, pos + 5)
        if hsize < 7 or pos + hsize > n:
            break
        if htype == 0x7B:                      # 结束块
            break
        data_size = 0
        if htype == 0x74:                      # 文件头
            p = pos + 7
            if p + 25 > n:
                break
            pack_size = u32(blob, p)
            p += 4
            unp_size = u32(blob, p)
            p += 4
            host_os = blob[p]
            p += 1
            file_crc = u32(blob, p)
            p += 4
            ftime = u32(blob, p)
            p += 4
            p += 2                             # UNP_VER + METHOD
            name_size = u16(blob, p)
            p += 2
            attr = u32(blob, p)
            p += 4
            high_pack = 0
            if hflags & 0x0100:                # LHD_LARGE
                high_pack = u32(blob, p)
                p += 8                         # HIGH_PACK_SIZE + HIGH_UNP_SIZE
            name_bytes = blob[p:p + name_size]
            p += name_size
            try:
                name = name_bytes.decode("utf-8")
            except UnicodeDecodeError:
                name = name_bytes.decode("gb18030", "replace")
            pack64 = pack_size | (high_pack << 32)
            entries.append({
                "name": name,
                "header_off": hpos,
                "header_size": hsize,
                "flags": hflags,
                "pack_size": pack64,
                "data_off": hpos + hsize,
            })
            data_size = pack64
        elif hflags & 0x8000:
            # 其它长块（如注释）：头里带 ADD_SIZE
            if pos + 11 <= n:
                data_size = u32(blob, pos + 7)
        nxt = pos + hsize + data_size
        if nxt <= hpos:
            break
        pos = nxt
    return entries, header_encrypted


def clear_rar4_password_flags(blob, entries):
    """清掉 RAR4 文件头的 LHD_PASSWORD(0x0004) 并重算 HEAD_CRC16。"""
    out = bytearray(blob)
    changed = False
    for e in entries:
        if not (e["flags"] & 0x0004):
            continue
        hpos = e["header_off"]
        hsize = e["header_size"]
        if hsize < 7 or hpos + hsize > len(out):
            continue
        hdr = bytearray(out[hpos:hpos + hsize])
        flags = struct.unpack_from("<H", hdr, 3)[0] & ~0x0004
        struct.pack_into("<H", hdr, 3, flags)
        crc16 = zlib.crc32(bytes(hdr[2:])) & 0xFFFF
        struct.pack_into("<H", hdr, 0, crc16)
        out[hpos:hpos + hsize] = hdr
        changed = True
    return bytes(out), changed


def test_bytes_with_7z(blob, suffix=".rar"):
    """把候选字节写到临时文件，用 7z 空密码测试。返回 (rc, out)。"""
    seven = find_7z()
    if not seven:
        return None, "未找到 7z.exe"
    with tempfile.TemporaryDirectory(prefix="fakeenc_") as td:
        tmp = Path(td) / ("candidate" + suffix)
        tmp.write_bytes(blob)
        return run_7z(seven, ["t", "-p", str(tmp)])


def diagnose_rar4(blob, path):
    """返回 (verdict, details, fixed_blob_or_None)。"""
    entries, header_encrypted = parse_rar4(blob)
    if header_encrypted:
        verdict, details = diagnose_with_7z(path, "RAR4")
        if verdict == "unknown":
            verdict = "real"
            details = [
                "RAR4：主头标记了加密（MHD_PASSWORD，位置在 0x0100）",
                "文件列表/后续头部被加密，空密码无法解析；属于真加密。",
            ]
        return verdict, details, None
    if not entries:
        # 空包、损坏或解析不到文件头：交给 7-Zip 兜底判断
        verdict, details = diagnose_with_7z(path, "RAR4")
        return verdict, details, None

    enc = [e for e in entries if e["flags"] & 0x0004]
    clean = [e for e in entries if not (e["flags"] & 0x0004)]
    if not enc:
        details = ["RAR4：%d 个文件都未设置加密标志（LHD_PASSWORD=0）" % len(entries)]
        for e in entries[:5]:
            details.append("  - %s（压缩后 %d 字节）" % (e["name"], e["pack_size"]))
        # 用 7-Zip 再看一眼，防止头部加密等被漏判
        seven = find_7z()
        if seven:
            rc, out = run_7z(seven, ["l", "-slt", "-p", str(path)])
            if rc != 0:
                v2, d2 = diagnose_with_7z(path, "RAR4")
                if v2 == "real":
                    return v2, d2, None
            elif "Encrypted = +" in out:
                v2, d2 = diagnose_with_7z(path, "RAR4")
                return v2, d2, None
        return "clean", details, None

    names = ", ".join(e["name"] for e in enc[:5])
    fixed, _changed = clear_rar4_password_flags(blob, entries)
    rc, out = test_bytes_with_7z(fixed, ".rar")
    if rc is None:
        return "unknown", [
            "RAR4：%d 个文件设置了加密标志（LHD_PASSWORD=0x0004）：%s"
            % (len(enc), names),
            "清除标志位并重算头 CRC 后需要 7z.exe 验证，但本机没找到 7-Zip。",
        ], None
    if rc == 0:
        details = [
            "RAR4：%d 个文件设置了加密标志（LHD_PASSWORD=0x0004）" % len(enc),
            "清标志位并重算头部 CRC 后，7-Zip 空密码完整性测试通过 → 伪加密",
            "命中文件：%s" % names,
        ]
        if clean:
            details.append("另有 %d 个文件本来就没有加密标志" % len(clean))
        return "fake", details, fixed
    details = [
        "RAR4：%d 个文件设置了加密标志：%s" % (len(enc), names),
        "清标志位并重算头部 CRC 后，7-Zip 空密码测试仍失败：%s"
        % _first_error_line(out),
        "说明数据区可能是真加密（也可能是数据损坏）；需要密码，可试 ARCHPR / john / hashcat。",
    ]
    return "real", details, None


def diagnose_no_encryption(kind):
    """GZIP/BZIP2/XZ/TAR 本身没有加密机制。"""
    names = {"gzip": "GZIP", "bzip2": "BZIP2", "xz": "XZ", "tar": "TAR"}
    label = names.get(kind, kind.upper())
    return "clean", [
        "%s 格式本身没有密码/伪加密标志位" % label,
        "如果怀疑其中嵌套了加密压缩包，请先解压，再用本脚本检查解出来的文件。",
    ]


def main():
    ap = argparse.ArgumentParser(
        description="判定 ZIP/RAR4/RAR5/7Z 是伪加密还是真加密；ZIP 和 RAR4 伪加密可清标志位另存",
        add_help=True,
    )
    ap.add_argument("target", nargs="?", help="要检查的压缩包")
    ap.add_argument("-o", "--output", help="清除伪加密后另存为这个文件（ZIP / RAR4）")
    ap.add_argument("--force", action="store_true", help="允许覆盖已存在的输出文件")
    args = ap.parse_args()

    if not args.target:
        ap.print_help()
        print("")
        print("例子：")
        print("  python -X utf8 fakeenc.py 可疑.zip")
        print("  python -X utf8 fakeenc.py 可疑.zip -o 明文.zip")
        print("  python -X utf8 fakeenc.py 可疑.rar            # 判定；RAR4 伪加密可加 -o 修复")
        print("  python -X utf8 fakeenc.py 可疑.7z             # 只判定")
        print("")
        print("支持的格式：ZIP、RAR4、RAR5、7Z、GZIP、BZIP2、XZ、TAR")
        print("提示：判定为伪加密后，加 -o 输出即可直接解压（ZIP / RAR4）。")
        return 0

    p = Path(args.target)
    if not p.is_file():
        print("[错误] 文件不存在: %s" % p, file=sys.stderr)
        return 1
    blob = p.read_bytes()
    if not blob:
        print("[错误] 文件为空", file=sys.stderr)
        return 1

    print("检查: %s  (%d 字节)" % (p.name, len(blob)))
    print("")

    kind = None
    if blob[:4] in (LOCAL_SIG, EOCD_SIG) or blob[:2] == b"PK":
        kind = "zip"
    elif blob[:7] == RAR4_SIG:
        kind = "rar4"
    elif blob[:8] == RAR5_SIG:
        kind = "rar5"
    elif blob[:6] == SEVENZ_SIG:
        kind = "7z"
    elif blob[:2] == GZIP_SIG:
        kind = "gzip"
    elif blob[:3] == BZIP2_SIG:
        kind = "bzip2"
    elif blob[:6] == XZ_SIG:
        kind = "xz"
    elif len(blob) >= 512 and blob[257:262] == b"ustar":
        kind = "tar"
    if kind is None:
        print("[错误] 不支持的压缩格式（开头: %s）" % blob[:8].hex(" "), file=sys.stderr)
        print("支持：ZIP、RAR4、RAR5、7Z、GZIP、BZIP2、XZ、TAR；其它格式先用 filetype.py 确认。",
              file=sys.stderr)
        return 1

    fixed = None
    if kind == "zip":
        verdict, details = diagnose_zip(blob)
        if verdict in ("fake", "mixed"):
            fixed = clear_zip_flags(blob)
    elif kind == "rar4":
        verdict, details, fixed = diagnose_rar4(blob, p)
    elif kind == "rar5":
        verdict, details = diagnose_with_7z(p, "RAR5")
    elif kind == "7z":
        verdict, details = diagnose_with_7z(p, "7Z")
    else:
        verdict, details = diagnose_no_encryption(kind)

    label = {
        "fake": "【伪加密】不需要密码，清标志位即可",
        "real": "【真加密】数据区是密文，需要密码",
        "mixed": "【混合】部分伪加密、部分真加密",
        "clean": "【未加密】这个包根本没有加密",
        "unknown": "【无法判定】",
    }[verdict]
    print("判定: %s" % label)
    print("")
    for d in details:
        print(d)
    print("")

    if verdict in ("fake", "mixed") and args.output:
        if fixed is None:
            print("[错误] 这个格式暂不支持自动清标志位另存（目前仅 ZIP 和 RAR4 支持 -o 修复）",
                  file=sys.stderr)
            return 1
        target = Path(args.output)
        if target.exists() and not args.force:
            print("[错误] 输出文件已存在：%s（加 --force 覆盖）" % target, file=sys.stderr)
            return 1
        target.write_bytes(fixed)
        print("已清除加密标志位并写出: %s" % target)
        print("")
        print("验证：")
        if kind == "zip":
            try:
                import zipfile
                with zipfile.ZipFile(str(target)) as zf:
                    names = zf.namelist()
                    print("  可以打开，共 %d 个条目" % len(names))
                    bad = zf.testzip()
                    if bad is None:
                        print("  全部条目 CRC 校验通过")
                        for n in names[:5]:
                            print("    - %s (%d 字节)" % (n, zf.getinfo(n).file_size))
                    else:
                        print("  条目 %s CRC 仍不对（数据区可能真的坏了）" % bad)
            except Exception as exc:  # noqa: BLE001
                print("  无法打开: %s" % exc)
        elif kind == "rar4":
            seven = find_7z()
            if not seven:
                print("  没找到 7z.exe，跳过验证（建议用 7z t 手动检查）")
            else:
                rc, out = run_7z(seven, ["t", "-p", str(target)])
                if rc == 0:
                    print("  7-Zip 完整性测试通过（Everything is Ok）")
                else:
                    print("  7-Zip 测试失败：%s" % _first_error_line(out))
        return 0

    if verdict in ("fake", "mixed"):
        if fixed is not None:
            print("加 -o 文件名 可以清除标志位并另存。")
        else:
            print("该格式暂不支持自动清除伪加密标志位，可用 7z / ARCHPR 进一步处理。")
        return 0
    if verdict == "real":
        print("这是真加密，本脚本无法破解。")
        if kind in ("rar5", "7z"):
            print("可以试：7z2john 提取哈希 + john/hashcat，或 ARCHPR（暴力/掩码）。")
        else:
            print("可以试：ARCHPR（暴力/掩码）、john（字典）、hashcat。")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
