#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""构造合成 Mach-O 用于自测，不依赖任何 Apple 工具链。

布局足够真实：__TEXT / __LINKEDIT 两个段，LC_BUILD_VERSION、LC_SYMTAB、
LC_DYLD_INFO_ONLY、LC_DYLD_CHAINED_FIXUPS，可被 lief 完整解析。
"""

import struct

MH_MAGIC_64 = 0xFEEDFACF
CPU_ARM64 = 0x0100000C

BASE_ADDR = 0x100000000

SYMS = [
    "_OBJC_CLASS_$_MTL4LibraryDescriptor",
    "_OBJC_CLASS_$_NSString",
    "_MTL4CommandQueue",
    "_os_sync_wait_on_address",
]


def align(n, a=8):
    return (n + a - 1) // a * a


def build_macho(minos=0x001A0000, sdk=0x001A0000, with_chained=True,
                with_bind=True, with_symtab=True, subs=0):
    strtab = b"\x00"
    str_off = {}
    for s in SYMS:
        str_off[s] = len(strtab)
        strtab += s.encode() + b"\x00"

    bind = b""
    if with_bind:
        b = bytearray()
        for s in SYMS:
            b += bytes([0x40]) + s.encode() + b"\x00"
            b += bytes([0x90])
        b += b"\x00"
        bind = bytes(b)

    chained = b""
    if with_chained:
        n = len(SYMS)
        imports_off = 28
        symbols_off = imports_off + 4 * n
        pool = b""
        poff = []
        for s in SYMS:
            poff.append(len(pool))
            pool += s.encode() + b"\x00"
        chained = struct.pack("<7I", 0, 0, imports_off, symbols_off, n, 1, 0)
        chained += b"".join(struct.pack("<I", (p << 9) | 1) for p in poff)
        chained += pool

    ncmds = 3  # 两个段 + LC_BUILD_VERSION
    if with_symtab:
        ncmds += 1
    if with_bind:
        ncmds += 1
    if with_chained:
        ncmds += 1
    cmds_size = 152 + 72 + 24  # __TEXT(+1 section) + __LINKEDIT + LC_BUILD_VERSION
    cmds_size += (24 if with_symtab else 0)
    cmds_size += (48 if with_bind else 0) + (16 if with_chained else 0)

    text_start = 32 + cmds_size
    text_size = 16
    text_end = text_start + text_size
    symoff = text_end
    nsyms = len(SYMS) if with_symtab else 0
    sym_size = nsyms * 16
    stroff = symoff + sym_size
    strsize = len(strtab) if with_symtab else 0
    bind_off = align(stroff + strsize, 8)
    bind_size = len(bind)
    chained_off = align(bind_off + bind_size, 8)
    total = chained_off + len(chained)

    text_seg = struct.pack(
        "<II16sQQQQiiII", 0x19, 152, b"__TEXT", BASE_ADDR, text_end,
        0, text_end, 5, 5, 1, 0)
    text_sect = struct.pack(
        "<16s16sQQIIIIIIII", b"__text", b"__TEXT", BASE_ADDR + text_start,
        text_size, text_start, 4, 0, 0, 0x80000400, 0, 0, 0)
    link_seg = struct.pack(
        "<II16sQQQQiiII", 0x19, 72, b"__LINKEDIT", BASE_ADDR + text_end,
        total - text_end, text_end, total - text_end, 1, 1, 0, 0)

    cmds = bytearray()
    cmds += text_seg + text_sect
    cmds += link_seg
    cmds += struct.pack("<IIIIII", 0x32, 24, 2, minos, sdk, 0)
    if with_symtab:
        cmds += struct.pack("<IIIIII", 0x02, 24, symoff, nsyms, stroff, strsize)
    if with_bind:
        cmds += struct.pack("<IIIIIIIIIIII", 0x80000022, 48,
                            0, 0, bind_off, bind_size, 0, 0, 0, 0, 0, 0)
    if with_chained:
        cmds += struct.pack("<IIII", 0x80000034, 16, chained_off, len(chained))
    assert len(cmds) == cmds_size, (len(cmds), cmds_size)

    header = struct.pack("<IiiIIIII", MH_MAGIC_64, CPU_ARM64, subs, 2,
                         ncmds, len(cmds), 0, 0)

    body = bytearray(total)
    body[0:32] = header
    body[32:32 + len(cmds)] = cmds
    body[text_start:text_end] = b"\xcc" * text_size
    if with_symtab:
        for i, s in enumerate(SYMS):
            struct.pack_into("<IBBhQ", body, symoff + i * 16,
                             str_off[s], 0x01, 0, 0, 0)
        body[stroff:stroff + strsize] = strtab
    if with_bind:
        body[bind_off:bind_off + bind_size] = bind
    if with_chained:
        body[chained_off:chained_off + len(chained)] = chained
    return bytes(body)


def wrap_fat(slices):
    n = len(slices)
    off = align(8 + 20 * n, 4096)
    entries = []
    offsets = []
    for s in slices:
        offsets.append(off)
        entries.append(struct.pack(">IIIII", CPU_ARM64, 0, off, len(s), 12))
        off = align(off + len(s), 4096)
    out = bytearray(struct.pack(">II", 0xCAFEBABE, n))
    for e in entries:
        out += e
    for s, o in zip(slices, offsets):
        if len(out) < o:
            out += b"\x00" * (o - len(out))
        out[o:o + len(s)] = s
    return bytes(out)


def cmd_offsets(raw, base=0):
    ncmds = struct.unpack_from("<I", raw, base + 16)[0]
    off = base + 32
    out = {}
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", raw, off)
        out.setdefault(cmd, off)
        off += cmdsize
    return out


def chained_import_values(raw, base=0):
    """返回 [(name, weak)]，用于断言。"""
    off = cmd_offsets(raw, base).get(0x80000034)
    if off is None:
        return []
    dataoff, datasize = struct.unpack_from("<II", raw, off + 8)
    h = base + dataoff
    (_, _, imports_off, symbols_off, count, ifmt, sfmt) = struct.unpack_from(
        "<7I", raw, h)
    pool = raw[h + symbols_off:h + datasize]
    out = []
    for i in range(count):
        v = struct.unpack_from("<I", raw, h + imports_off + i * 4)[0]
        name_off = (v >> 9) & 0x7FFFFF
        end = pool.index(b"\x00", name_off)
        out.append((pool[name_off:end].decode(), bool((v >> 8) & 1)))
    return out


def read_minos(raw, base=0):
    off = cmd_offsets(raw, base).get(0x32)
    if off is None:
        return None
    return struct.unpack_from("<I", raw, off + 12)[0]
