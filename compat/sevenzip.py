"""最小 7z 归档写入器，供规则包用例生成 `BundleMRS.7z`。

每个文件单独成一个文件夹，可选 Copy 或 LZMA2 编码，头部可选是否再经 LZMA2 编码。
"""

import binascii
import lzma
import struct

SIGNATURE = b"7z\xbc\xaf\x27\x1c\x00\x04"
EPOCH_DIFFERENCE = 11644473600


def number(value):
    """7z 的变长整数：首字节高位的 1 的个数表示后续字节数。"""
    for extra in range(8):
        if value < 1 << (7 * (extra + 1)):
            high = value >> (8 * extra)
            first = (0xFF << (8 - extra)) & 0xFF | high
            return bytes([first]) + value.to_bytes(8, "little")[:extra]
    return b"\xff" + value.to_bytes(8, "little")


def lzma2(data):
    compressed = lzma.compress(
        data, format=lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 1 << 20}]
    )
    # 字典 1 MiB 对应属性字节 16。
    return compressed, b"\x21", b"\x10"


def copy(data):
    return data, b"\x00", None


def coder(method, properties):
    if properties is None:
        return bytes([len(method)]) + method
    return bytes([len(method) | 0x20]) + method + number(len(properties)) + properties


def streams_info(packed, folders):
    """packed: 各打包流长度；folders: (编码器, 解包长度, CRC 或 None)。"""
    info = b"\x06" + number(0) + number(len(packed)) + b"\x09" + b"".join(map(number, packed)) + b"\x00"
    info += b"\x07\x0b" + number(len(folders)) + b"\x00"
    for method, properties, _, _ in folders:
        info += number(1) + coder(method, properties)
    info += b"\x0c" + b"".join(number(size) for _, _, size, _ in folders)
    info += b"\x0a\x01" + b"".join(struct.pack("<I", crc) for *_, crc in folders)
    info += b"\x00"
    return info


def files_info(entries):
    names = b"\x00" + b"".join(name.encode("utf-16-le") + b"\x00\x00" for name, *_ in entries)
    times = b"\x01\x00" + b"".join(
        struct.pack("<Q", int((mtime + EPOCH_DIFFERENCE) * 10_000_000)) for _, _, mtime in entries
    )
    info = b"\x05" + number(len(entries))
    info += b"\x11" + number(len(names)) + names
    info += b"\x14" + number(len(times)) + times
    return info + b"\x00"


def archive(files, *, compression="lzma2", encode_header=False):
    """files: [(名称, 内容, 修改时间 Unix 秒)]。返回归档字节。"""
    encoder = lzma2 if compression == "lzma2" else copy
    packed, folders, body = [], [], b""
    for _, data, _ in files:
        stream, method, properties = encoder(data)
        packed.append(len(stream))
        folders.append((method, properties, len(data), binascii.crc32(data)))
        body += stream
    header = b"\x01\x04" + streams_info(packed, folders) + b"\x08\x00\x00" + files_info(files) + b"\x00"
    if encode_header:
        stream, method, properties = lzma2(header)
        offset = len(body)
        body += stream
        info = streams_info([len(stream)], [(method, properties, len(header), binascii.crc32(header))])
        # kEncodedHeader 的打包位置相对于签名头之后。
        info = b"\x06" + number(offset) + info[2:]
        header = b"\x17" + info + b"\x00"
    start = struct.pack("<QQI", len(body), len(header), binascii.crc32(header))
    return SIGNATURE + struct.pack("<I", binascii.crc32(start)) + start + body + header
