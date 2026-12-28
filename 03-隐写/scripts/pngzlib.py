# -*- coding: utf-8 -*-
"""PNG 多 zlib 流提取。

做什么：
    解析 PNG 的 IHDR / IDAT / IEND，把全部 IDAT 数据拼起来后按 zlib 流
    逐段解压。正常的 PNG 只有 1 段 zlib（就是可见图本身）；如果出题人把
    第二段 zlib 追加进 IDAT 数据里（PNG 解码器只读第一段，多余的会被忽略），
    这个脚本能发现并把它解出来：
      * 如果解出来的长度/行滤波字节正好符合 IHDR 的扫描线格式，
        就重新包成一张 PNG（等宽高、同颜色类型）；
      * 否则按魔数判断文件类型（png/zip/gif/jpg/...），或当文本导出。

为什么需要：
    binwalk 会报出 "Zlib compressed data"（0x29 是每张 PNG 都有的 IDAT
    正常误报），但 PNG 的 IDAT 是按块存的，块与块之间夹着块头/CRC，
    直接对文件里 0x105730 处的原始字节解压会失败；必须先把 IDAT 的数据
    部分拼接起来再解压。工具箱之前没有专门做这一步的脚本。

用法示例：
    python -X utf8 pngzlib.py 图.png                 # 只分析，不写文件
    python -X utf8 pngzlib.py 图.png -o outdir       # 提取额外流到 outdir
    python -X utf8 pngzlib.py 图.png -o outdir --force

已知限制：
    * 只处理非隔行（interlace=0）、位深 8 的 PNG 才能自动把隐藏流还原成图；
      其他情况若解压出来是完整 PNG/ZIP 等仍会按魔数导出原始数据。
    * 隐藏流如果不是从 IDAT 起点紧接着开始，脚本会在剩余的 IDAT 数据里
      搜索合法的 zlib 头（78 9C / 78 DA 等）再尝试解压；搜索可能误中，
      解压失败会继续往后找。
"""
from __future__ import annotations

import argparse
import struct
import sys
import zlib
from pathlib import Path

PNG_SIG = b"\x89PNG\r\n\x1a\n"

# 解压后数据开头的常见魔数 -> 扩展名
MAGICS = (
    (PNG_SIG, "png"),
    (b"PK\x03\x04", "zip"),
    (b"PK\x05\x06", "zip"),
    (b"PK\x07\x08", "zip"),
    (b"GIF87a", "gif"),
    (b"GIF89a", "gif"),
    (b"\xff\xd8\xff", "jpg"),
    (b"Rar!\x1a\x07", "rar"),
    (b"\x1f\x8b", "gz"),
    (b"BZh", "bz2"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"%PDF-", "pdf"),
    (b"SQLite format 3\x00", "sqlite"),
)

# 8-bit PNG 各颜色类型每像素字节数
BPP = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}


def read_png(path):
    """读取 PNG 结构，返回 dict。只读，不改输入。"""
    data = path.read_bytes()
    if len(data) < 8 or data[:8] != PNG_SIG:
        raise ValueError("不是 PNG 文件（缺少 89 50 4E 47 0D 0A 1A 0A 文件头）")
    chunks = []
    off = 8
    while off + 8 <= len(data):
        length, ctype = struct.unpack(">I4s", data[off:off + 8])
        if off + 12 + length > len(data):
            raise ValueError(
                "PNG 块不完整：offset=0x%X type=%r length=%d" % (off, ctype, length)
            )
        chunks.append({
            "type": ctype.decode("latin1"),
            "offset": off,
            "data_offset": off + 8,
            "length": length,
            "data": data[off + 8:off + 8 + length],
            "crc_offset": off + 8 + length,
        })
        off = off + 12 + length
        if ctype == b"IEND":
            break
    ihdr = None
    for c in chunks:
        if c["type"] == "IHDR":
            ihdr = c
            break
    if ihdr is None or len(ihdr["data"]) < 13:
        raise ValueError("缺少 IHDR 块，无法确定图片尺寸")
    width, height, bit_depth, color_type, comp, filt, interlace = struct.unpack(
        ">IIBBBBB", ihdr["data"][:13]
    )
    idat_parts = [(c["data_offset"], c["length"]) for c in chunks if c["type"] == "IDAT"]
    if not idat_parts:
        raise ValueError("PNG 里没有 IDAT 块")
    idat = b"".join(c["data"] for c in chunks if c["type"] == "IDAT")
    plte = None
    for c in chunks:
        if c["type"] == "PLTE":
            plte = c["data"]
            break
    return {
        "data": data,
        "chunks": chunks,
        "width": width,
        "height": height,
        "bit_depth": bit_depth,
        "color_type": color_type,
        "interlace": interlace,
        "ihdr_raw": ihdr["data"][:13],
        "idat": idat,
        "idat_parts": idat_parts,
        "plte": plte,
    }


def map_start(parts, logical):
    """IDAT 拼接后的逻辑偏移(流起点) -> 原文件里对应数据字节的偏移。"""
    acc = 0
    for file_off, length in parts:
        if logical < acc + length:
            return file_off + (logical - acc)
        acc += length
    if logical == acc and parts:
        return parts[-1][0] + parts[-1][1]
    return None


def map_end(parts, logical):
    """IDAT 拼接后的逻辑偏移(流结束, 不包含) -> 原文件里最后字节之后的位置。"""
    acc = 0
    for file_off, length in parts:
        if logical <= acc + length:
            if logical <= acc:
                return file_off
            return file_off + (logical - acc)
        acc += length
    return None


def find_zlib_header(buf, start):
    """找下一个合法 zlib 头：CMF 低 4 位=8(deflate)，窗口<=32K，无预设字典，校验和%31==0。"""
    i = start
    n = len(buf)
    while i + 2 <= n:
        cmf = buf[i]
        flg = buf[i + 1]
        if ((cmf & 0x0F) == 8 and (cmf >> 4) <= 7 and (flg & 0x20) == 0
                and (((cmf << 8) | flg) % 31) == 0):
            return i
        i += 1
    return None


def scan_streams(idat):
    """顺序解出 IDAT 数据里拼接的所有 zlib 流。"""
    streams = []
    skipped = []  # (逻辑偏移, 跳过的字节数)
    pos = 0
    n = len(idat)
    while pos < n:
        cand = find_zlib_header(idat, pos)
        if cand is None:
            break
        if cand > pos:
            skipped.append((pos, cand - pos))
        pos = cand
        d = zlib.decompressobj()
        try:
            raw = d.decompress(idat[pos:])
            raw += d.flush()
        except zlib.error:
            # 候选头是误报（或数据损坏），跳过这个字节继续找
            skipped.append((pos, 1))
            pos += 1
            continue
        if not d.eof:
            # 没读到流结束标记：可能是数据被截断；把已解出的也算一段并停下
            streams.append({
                "logical_start": pos,
                "compressed": n - pos,
                "raw": raw,
                "incomplete": True,
            })
            pos = n
            break
        consumed = n - pos - len(d.unused_data)
        streams.append({
            "logical_start": pos,
            "compressed": consumed,
            "raw": raw,
            "incomplete": False,
        })
        pos += consumed
    leftover = n - pos
    return streams, skipped, leftover


def check_scanline(raw, width, height, bit_depth, color_type, interlace):
    """判断解压结果是否正好是 IHDR 对应的 8-bit 非隔行扫描线数据。"""
    if bit_depth != 8 or interlace != 0 or color_type not in BPP:
        return False
    stride = width * BPP[color_type]
    expected = height * (stride + 1)
    if len(raw) != expected:
        return False
    # 每行第一个字节必须是行滤波类型 0..4
    for y in range(height):
        if raw[y * (stride + 1)] > 4:
            return False
    return True


def classify(raw):
    """返回 (类型描述, 建议扩展名)。"""
    for magic, ext in MAGICS:
        if raw.startswith(magic):
            return ("%s 文件（魔数匹配）" % ext.upper()), ext
    sample = raw[:4096]
    if sample:
        printable = sum(
            1 for b in sample if 32 <= b < 127 or b in (9, 10, 13)
        )
        if printable / float(len(sample)) >= 0.85:
            return "文本数据", "txt"
    return "未知二进制数据", "bin"


def make_chunk(ctype, payload):
    return (struct.pack(">I", len(payload)) + ctype + payload
            + struct.pack(">I", zlib.crc32(ctype + payload) & 0xFFFFFFFF))


def build_png(ihdr_raw, raw_scanlines, plte=None):
    """用原始 IHDR + 重新压缩的扫描线重建一张 PNG（行滤波字节已在 raw 里）。"""
    out = bytearray(PNG_SIG)
    out += make_chunk(b"IHDR", ihdr_raw)
    if plte:
        out += make_chunk(b"PLTE", plte)
    out += make_chunk(b"IDAT", zlib.compress(raw_scanlines, 9))
    out += make_chunk(b"IEND", b"")
    return bytes(out)


def preview_text(raw, limit=120):
    text = raw[:limit].decode("utf-8", "replace")
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    return text


def describe(streams, info):
    """打印分析结果，返回每段的判定信息（给写文件用）。"""
    width = info["width"]
    height = info["height"]
    bit_depth = info["bit_depth"]
    color_type = info["color_type"]
    interlace = info["interlace"]
    idat = info["idat"]
    parts = info["idat_parts"]
    results = []
    for i, s in enumerate(streams):
        start = s["logical_start"]
        comp = s["compressed"]
        raw = s["raw"]
        hdr = idat[start:start + 2].hex(" ")
        adler_stored = None
        if comp >= 4 and not s["incomplete"]:
            adler_stored = idat[start + comp - 4:start + comp]
        is_scan = check_scanline(raw, width, height, bit_depth, color_type, interlace)
        if is_scan:
            if i == 0:
                verdict = "主图扫描线（与 IHDR 一致）"
            else:
                verdict = "隐藏图扫描线（与 IHDR 一致，可还原为 PNG）"
            ext = "png"
        else:
            verdict, ext = classify(raw)
            if i == 0 and not s["incomplete"]:
                verdict = "第一段（主图）：" + verdict
        file_start = map_start(parts, start)
        file_end = map_end(parts, start + comp) if not s["incomplete"] else None
        adler_computed = zlib.adler32(raw) & 0xFFFFFFFF
        line = "  [流 %d] IDAT+%d（文件 0x%X，头 %s）" % (i + 1, start, file_start, hdr)
        if s["incomplete"]:
            line += "  ⚠ 不完整（未读到流结束标记）"
        else:
            line += "  压缩 %d 字节" % comp
        line += "  解压 %d 字节  Adler32 0x%08X" % (len(raw), adler_computed)
        if adler_stored is not None:
            stored_val = struct.unpack(">I", adler_stored)[0]
            if stored_val != adler_computed:
                line += "（流尾记录值 0x%08X 不一致）" % stored_val
        if file_end is not None:
            line += "  文件尾 0x%X" % file_end
        print(line)
        print("        判定：%s" % verdict)
        if ext == "txt":
            print("        文本预览：%s" % preview_text(raw))
        results.append({"scanline": is_scan, "ext": ext, "verdict": verdict})
    return results


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="pngzlib.py",
        description="提取 PNG 的 IDAT 数据里拼接的多段 zlib 流（隐藏图片/文件）",
        epilog="例子: python -X utf8 pngzlib.py 图.png -o outdir",
    )
    parser.add_argument("image", nargs="?", help="PNG 文件路径")
    parser.add_argument("-o", "--output", help="输出目录（不给则只分析，不写文件）")
    parser.add_argument("--force", action="store_true", help="输出文件已存在时允许覆盖")
    args = parser.parse_args(argv)

    if not args.image:
        print("PNG 多 zlib 流提取 — 找 IDAT 数据里拼在可见图后面的隐藏压缩流")
        print("")
        print("用法:")
        print("  python -X utf8 pngzlib.py 图.png")
        print("      只分析 IDAT 里有几段 zlib 流，打印起止偏移、Adler-32 与判定")
        print("  python -X utf8 pngzlib.py 图.png -o outdir [--force]")
        print("      把第 2 段起的隐藏流解出来：能还原成图的写成 PNG，其余按类型导出")
        print("")
        print("说明: binwalk 报 0x29 处的 zlib 是每张 PNG 都有的 IDAT，正常；")
        print("      出现第二段及以后才是隐藏流。IDAT 分块头/CRC 会被自动跳过，")
        print("      不要把文件里 0x105730 之类的偏移直接拿去 zlib 解压。")
        return 0

    src = Path(args.image)
    if not src.is_file():
        print("错误：找不到文件 %s" % src, file=sys.stderr)
        return 2
    try:
        info = read_png(src)
    except (OSError, ValueError) as exc:
        print("错误：%s" % exc, file=sys.stderr)
        return 1

    streams, skipped, leftover = scan_streams(info["idat"])
    print("文件: %s" % src)
    print("大小: %d 字节  IHDR: %d x %d，位深 %d，颜色类型 %d，隔行 %d" % (
        len(info["data"]), info["width"], info["height"],
        info["bit_depth"], info["color_type"], info["interlace"]))
    print("IDAT: %d 块，数据合计 %d 字节" % (
        len(info["idat_parts"]), len(info["idat"])))
    print("")
    if not streams:
        print("没有解出任何 zlib 流（文件可能损坏，或 IDAT 不是合法 zlib）")
        return 1
    print("共发现 %d 段 zlib 流：" % len(streams))
    results = describe(streams, info)
    if skipped:
        total_skip = sum(n for _, n in skipped)
        print("注意：跳过了 %d 字节非 zlib 数据（碎片/填充/误报候选）" % total_skip)
    if leftover:
        print("尾部还有 %d 字节不属于任何 zlib 流（可能是附加数据或填充）" % leftover)
    if len(streams) == 1:
        print("结论：只发现 1 段 zlib（主图本身的像素数据），没有额外的隐藏流。")
    else:
        print("结论：发现 %d 段额外隐藏流。" % (len(streams) - 1))

    if not args.output:
        if len(streams) > 1:
            print("提示：加 -o outdir 可把隐藏流提取成文件。")
        return 0

    if len(streams) == 1:
        print("没有额外隐藏流，未写出文件。")
        return 0

    outdir = Path(args.output)
    if outdir.exists() and not outdir.is_dir():
        print("错误：输出路径已存在但不是目录：%s" % outdir, file=sys.stderr)
        return 1

    # 先算好所有要写的文件，再统一检查冲突，避免写一半报错
    planned = []
    for i, s in enumerate(streams):
        if i == 0:
            continue
        if results[i]["scanline"]:
            content = build_png(info["ihdr_raw"], s["raw"], info["plte"])
            ext = "png"
        else:
            content = s["raw"]
            ext = results[i]["ext"]
        name = "stream_%d.%s" % (i + 1, ext)
        target = outdir / name
        if target.exists() and not args.force:
            print("错误：输出文件已存在：%s（加 --force 覆盖）" % target, file=sys.stderr)
            return 1
        planned.append((target, content))

    outdir.mkdir(parents=True, exist_ok=True)
    print("")
    for target, content in planned:
        target.write_bytes(content)
        print("已写出: %s（%d 字节）" % (target, len(content)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
