#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ipafixer -- 修复"用高版本 iOS SDK 编译、无法在低版本系统启动"的 IPA。

典型场景（dyld 在 main 之前就 abort）：

    termination: DYLD / Symbol missing
    "Symbol not found: _OBJC_CLASS_$_MTL4LibraryDescriptor"
    "built for iOS 26.0 which is newer than running OS"

做两件事，全部为等长原地修改（不移动任何段、不改变文件大小）：

  1. 把 LC_BUILD_VERSION 的 minos 降到目标版本（默认 17.0），
     并同步处理旧的 LC_VERSION_MIN_IPHONEOS。
  2. 把目标符号（默认所有含 "MTL4" 的导入）从"硬导入"改成"弱导入"：
       - LC_DYLD_CHAINED_FIXUPS 的 imports 表：置 weak_import 位
       - LC_DYLD_INFO(_ONLY) 的 bind / lazy_bind opcode 流：置 WEAK_IMPORT flag
       - LC_SYMTAB 的 nlist.n_desc：置 N_WEAK_REF
     弱导入缺失时 dyld 填 0 而不是 halt，只要运行时不走那条分支就不会崩。

只依赖 Python 3 标准库。
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
import zlib

# ---------------------------------------------------------------- 常量

MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF

LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x02
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
LC_CODE_SIGNATURE = 0x1D
LC_BUILD_VERSION = 0x32
LC_VERSION_MIN_IPHONEOS = 0x25
LC_DYLD_CHAINED_FIXUPS = 0x80000034

N_WEAK_REF = 0x0040
N_TYPE = 0x0E
N_UNDF = 0x00
N_EXT = 0x01

BIND_OPCODE_MASK = 0xF0
BIND_IMMEDIATE_MASK = 0x0F
BIND_OPCODE_DONE = 0x00
BIND_OPCODE_SET_DYLIB_ORDINAL_IMM = 0x10
BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB = 0x20
BIND_OPCODE_SET_DYLIB_SPECIAL_IMM = 0x30
BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM = 0x40
BIND_OPCODE_SET_TYPE_IMM = 0x50
BIND_OPCODE_SET_ADDEND_SLEB = 0x60
BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB = 0x70
BIND_OPCODE_ADD_ADDR_ULEB = 0x80
BIND_OPCODE_DO_BIND = 0x90
BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB = 0xA0
BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED = 0xB0
BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB = 0xC0
BIND_OPCODE_THREADED = 0xD0
BIND_SYMBOL_FLAGS_WEAK_IMPORT = 0x01

CHAINED_IMPORT = 1
CHAINED_IMPORT_ADDEND = 2
CHAINED_IMPORT_ADDEND64 = 3

# 常开：iOS 18/26 才有的 API 家族。符号存在时弱导入不影响行为，
# 不存在时把 dyld 的 abort 变成「继续往下跑」。
DEFAULT_SYMBOL_PATTERNS = ("MTL", "os_sync_", "GlassEffect")


def match_symbol(name, patterns):
    """patterns 含 "*" 表示全部未定义符号都弱化（宽松模式）。"""
    for p in patterns:
        if p == "*" or p in name:
            return True
    return False


class FixError(Exception):
    pass


# ---------------------------------------------------------------- 小工具

def _uleb(data, off):
    """返回 (值, 字节长度)。"""
    result = 0
    shift = 0
    start = off
    while True:
        if off >= len(data):
            raise FixError("ULEB 越界")
        b = data[off]
        off += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
        if shift > 63:
            raise FixError("ULEB 过长")
    return result, off - start


def _sleb(data, off):
    result = 0
    shift = 0
    start = off
    while True:
        if off >= len(data):
            raise FixError("SLEB 越界")
        b = data[off]
        off += 1
        result |= (b & 0x7F) << shift
        shift += 7
        if not (b & 0x80):
            if b & 0x40:
                result -= 1 << shift
            break
    return result, off - start


def _cstr(buf, off):
    end = buf.find(b"\x00", off)
    if end < 0:
        raise FixError("字符串未以 NUL 结尾")
    return buf[off:end].decode("utf-8", "replace")


def parse_version(text):
    """'17' / '17.0' / '17.0.1' -> packed uint32"""
    parts = str(text).strip().split(".")
    if not 1 <= len(parts) <= 3:
        raise ValueError("版本号格式应为 X / X.Y / X.Y.Z")
    nums = [int(p) for p in parts]
    while len(nums) < 3:
        nums.append(0)
    if any(n < 0 or n > 0xFF for n in nums):
        raise ValueError("版本号段超出范围")
    return (nums[0] << 16) | (nums[1] << 8) | nums[2]


def format_version(packed):
    return "%d.%d.%d" % ((packed >> 16) & 0xFF, (packed >> 8) & 0xFF, packed & 0xFF)


def is_macho(data):
    if len(data) < 8:
        return False
    le = struct.unpack_from("<I", data, 0)[0]
    be = struct.unpack_from(">I", data, 0)[0]
    return le in (MH_MAGIC_64,) or be in (FAT_MAGIC, FAT_MAGIC_64)


def _cputype_name(cputype, cpusubtype):
    if cputype == 0x0100000C:
        return "arm64e" if (cpusubtype & 0xFF) == 2 else "arm64"
    if cputype == 0x0200000C:
        return "arm64_32"
    if cputype == 7:
        return "i386"
    if cputype == 0x01000007:
        return "x86_64"
    return "cpu%d" % cputype


# ---------------------------------------------------------------- Mach-O

class Slice:
    """一个 Mach-O 切片（thin 时就是整个文件）。"""

    def __init__(self, data, base, size):
        self.data = data          # 整个文件的 bytearray
        self.base = base          # 切片在文件中的起始偏移
        self.size = size
        if size < 32:
            raise FixError("切片太小，不是 Mach-O")
        magic = struct.unpack_from("<I", data, base)[0]
        if magic != MH_MAGIC_64:
            raise FixError("只支持 64 位 Mach-O (magic=0x%08X)" % magic)
        (_, self.cputype, self.cpusubtype, self.filetype,
         self.ncmds, self.sizeofcmds, self.flags, _) = struct.unpack_from(
            "<IiiIIIII", data, base)
        self.cmds = []            # (cmd, cmdsize, cmd_off)
        off = 32
        for _ in range(self.ncmds):
            if off + 8 > size:
                break
            cmd, cmdsize = struct.unpack_from("<II", data, base + off)
            if cmdsize < 8:
                break
            self.cmds.append((cmd, cmdsize, off))
            off += cmdsize

    @property
    def arch(self):
        return _cputype_name(self.cputype, self.cpusubtype)

    def find(self, *cmds):
        return [c for c in self.cmds if c[0] in cmds]

    # -- 版本 ---------------------------------------------------------

    def build_version_offsets(self):
        """返回 [(cmd_off, minos_off, sdk_off, kind)]，offsets 相对切片。"""
        out = []
        for cmd, cmdsize, off in self.cmds:
            if cmd == LC_BUILD_VERSION and cmdsize >= 24:
                out.append((off, off + 12, off + 16, "LC_BUILD_VERSION"))
            elif cmd == LC_VERSION_MIN_IPHONEOS and cmdsize >= 16:
                out.append((off, off + 8, off + 12, "LC_VERSION_MIN_IPHONEOS"))
        return out

    def read_minos(self):
        vals = []
        for _, minos_off, _, kind in self.build_version_offsets():
            vals.append((kind, struct.unpack_from("<I", self.data, self.base + minos_off)[0]))
        return vals

    def set_minos(self, packed, target_packed, notes):
        changed = False
        for cmd_off, minos_off, sdk_off, kind in self.build_version_offsets():
            abs_off = self.base + minos_off
            old = struct.unpack_from("<I", self.data, abs_off)[0]
            if old <= target_packed:
                notes.append("%s minos 已是 %s，跳过" % (kind, format_version(old)))
                continue
            struct.pack_into("<I", self.data, abs_off, packed)
            notes.append("%s minos %s -> %s" % (kind, format_version(old), format_version(packed)))
            changed = True
        return changed

    # -- 符号弱化 -----------------------------------------------------

    def patch_chained_imports(self, patterns, notes):
        hits = []
        for cmd, cmdsize, off in self.find(LC_DYLD_CHAINED_FIXUPS):
            if cmdsize < 16:
                continue
            dataoff, datasize = struct.unpack_from("<II", self.data, self.base + off + 8)
            if datasize == 0:
                continue
            h = self.base + dataoff
            try:
                (ver, starts_off, imports_off, symbols_off, count,
                 ifmt, sfmt) = struct.unpack_from("<7I", self.data, h)
            except struct.error:
                raise FixError("chained fixups 头损坏")
            if ifmt not in (CHAINED_IMPORT, CHAINED_IMPORT_ADDEND, CHAINED_IMPORT_ADDEND64):
                notes.append("未知 chained imports_format=%d，跳过" % ifmt)
                continue
            raw_pool = bytes(self.data[h + symbols_off: h + datasize])
            if sfmt == 0:
                pool = raw_pool
            elif sfmt == 1:
                try:
                    pool = zlib.decompress(raw_pool)
                except zlib.error:
                    notes.append("chained 符号池解压失败，跳过")
                    continue
            else:
                notes.append("未知 chained symbols_format=%d，跳过" % sfmt)
                continue

            entry_size = 4 if ifmt in (CHAINED_IMPORT, CHAINED_IMPORT_ADDEND) else 8
            for i in range(count):
                e = h + imports_off + i * entry_size
                if e + entry_size > h + datasize:
                    break
                if ifmt == CHAINED_IMPORT_ADDEND64:
                    val = struct.unpack_from("<Q", self.data, e)[0]
                    lib_ord = val & 0xFFFF
                    weak = bool((val >> 16) & 1)
                    name_off = (val >> 32) & 0xFFFFFFFF
                else:
                    val = struct.unpack_from("<I", self.data, e)[0]
                    lib_ord = val & 0xFF
                    weak = bool((val >> 8) & 1)
                    name_off = (val >> 9) & 0x7FFFFF
                if name_off >= len(pool):
                    continue
                try:
                    name = _cstr(pool, name_off)
                except FixError:
                    continue
                if not match_symbol(name, patterns):
                    continue
                if weak:
                    hits.append((name, "已弱导入"))
                    continue
                if ifmt == CHAINED_IMPORT_ADDEND64:
                    struct.pack_into("<Q", self.data, e, val | (1 << 16))
                else:
                    struct.pack_into("<I", self.data, e, val | (1 << 8))
                hits.append((name, "chained-fixups"))
        for name, how in hits:
            notes.append("weak %-46s (%s)" % (name, how))
        return [n for n, h in hits if h != "已弱导入"]

    def patch_bind_opcodes(self, patterns, notes):
        """处理 LC_DYLD_INFO(_ONLY) 的 bind / lazy bind 流。"""
        changed = []
        for cmd, cmdsize, off in self.find(LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
            if cmdsize < 48:
                continue
            _, bind_size = struct.unpack_from("<II", self.data, self.base + off + 16)
            _, lazy_size = struct.unpack_from("<II", self.data, self.base + off + 32)
            for stream_off, stream_size in ((16, bind_size), (32, lazy_size)):
                if stream_size == 0:
                    continue
                start = self.base + struct.unpack_from("<I", self.data, self.base + off + stream_off)[0]
                names = self._scan_bind(start, stream_size, patterns)
                for name in names:
                    if name not in changed:
                        changed.append(name)
                        notes.append("weak %-46s (bind-opcodes)" % name)
        return changed

    def _scan_bind(self, start, size, patterns):
        data = self.data
        i = 0
        hits = []
        while i < size:
            b = data[start + i]
            op = b & BIND_OPCODE_MASK
            imm = b & BIND_IMMEDIATE_MASK
            if op == BIND_OPCODE_DONE:
                i += 1
            elif op in (BIND_OPCODE_SET_DYLIB_ORDINAL_IMM,
                        BIND_OPCODE_SET_DYLIB_SPECIAL_IMM,
                        BIND_OPCODE_SET_TYPE_IMM,
                        BIND_OPCODE_DO_BIND,
                        BIND_OPCODE_DO_BIND_ADD_ADDR_IMM_SCALED):
                i += 1
            elif op == BIND_OPCODE_SET_DYLIB_ORDINAL_ULEB:
                _, n = _uleb(data, start + i + 1)
                i += 1 + n
            elif op == BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM:
                end = data.find(b"\x00", start + i + 1, start + size)
                if end < 0:
                    break
                name = data[start + i + 1:end].decode("utf-8", "replace")
                if match_symbol(name, patterns):
                    if not (imm & BIND_SYMBOL_FLAGS_WEAK_IMPORT):
                        data[start + i] = b | BIND_SYMBOL_FLAGS_WEAK_IMPORT
                        hits.append(name)
                i = end - start + 1
            elif op == BIND_OPCODE_SET_ADDEND_SLEB:
                _, n = _sleb(data, start + i + 1)
                i += 1 + n
            elif op in (BIND_OPCODE_SET_SEGMENT_AND_OFFSET_ULEB,
                        BIND_OPCODE_ADD_ADDR_ULEB,
                        BIND_OPCODE_DO_BIND_ADD_ADDR_ULEB):
                _, n = _uleb(data, start + i + 1)
                i += 1 + n
            elif op == BIND_OPCODE_DO_BIND_ULEB_TIMES_SKIPPING_ULEB:
                _, n1 = _uleb(data, start + i + 1)
                _, n2 = _uleb(data, start + i + 1 + n1)
                i += 1 + n1 + n2
            elif op == BIND_OPCODE_THREADED:
                # threaded bind 与 chained fixups 互斥，遇到就停止解析该流
                break
            else:
                break
        return hits

    def patch_symtab(self, patterns, notes):
        changed = []
        for cmd, cmdsize, off in self.find(LC_SYMTAB):
            if cmdsize < 24:
                continue
            symoff, nsyms, stroff, strsize = struct.unpack_from(
                "<IIII", self.data, self.base + off + 8)
            if not symoff or not nsyms:
                continue
            str_base = self.base + stroff
            for i in range(nsyms):
                entry = self.base + symoff + i * 16
                if entry + 16 > len(self.data):
                    break
                n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from(
                    "<IBBHQ", self.data, entry)
                if (n_type & N_TYPE) != N_UNDF or not (n_type & N_EXT):
                    continue
                if n_strx == 0 or n_strx >= strsize:
                    continue
                try:
                    name = _cstr(self.data, str_base + n_strx)
                except FixError:
                    continue
                if not match_symbol(name, patterns):
                    continue
                if n_desc & N_WEAK_REF:
                    continue
                struct.pack_into("<H", self.data, entry + 6, n_desc | N_WEAK_REF)
                changed.append(name)
                notes.append("weak %-46s (symtab n_desc)" % name)
        return changed


class MachOFile:
    def __init__(self, path):
        self.path = path
        with open(path, "rb") as f:
            self.data = bytearray(f.read())
        if not is_macho(self.data):
            raise FixError("不是 Mach-O 文件")
        self.slices = []
        be = struct.unpack_from(">I", self.data, 0)[0]
        if be in (FAT_MAGIC, FAT_MAGIC_64):
            n = struct.unpack_from(">I", self.data, 4)[0]
            if n > 64:
                raise FixError("fat 头异常")
            entry = 20 if be == FAT_MAGIC else 32
            off = 8
            for _ in range(n):
                if be == FAT_MAGIC:
                    cputype, cpusubtype, s_off, s_size = struct.unpack_from(">IIII", self.data, off)
                else:
                    cputype, cpusubtype, s_off, s_size = struct.unpack_from(">IIQQ", self.data, off)
                self.slices.append(Slice(self.data, s_off, s_size))
                off += entry
        else:
            self.slices.append(Slice(self.data, 0, len(self.data)))

    def save(self):
        tmp = self.path + ".ipafixer.tmp"
        with open(tmp, "wb") as f:
            f.write(self.data)
        os.chmod(tmp, os.stat(self.path).st_mode & 0o7777)
        os.replace(tmp, self.path)


# ---------------------------------------------------------------- IPA 层

def iter_macho_files(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                continue
            try:
                if os.path.getsize(full) < 32:
                    continue
                with open(full, "rb") as f:
                    head = f.read(8)
            except OSError:
                continue
            if is_macho(head):
                yield full


def unpack_ipa(ipa, dst):
    with zipfile.ZipFile(ipa) as zf:
        for info in zf.infolist():
            name = info.filename
            if not name or name.startswith("/") or ".." in name.split("/"):
                raise FixError("IPA 内存在可疑路径: %s" % name)
            target = os.path.join(dst, name)
            mode = (info.external_attr >> 16) & 0xFFFF
            if name.endswith("/"):
                os.makedirs(target, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target) or dst, exist_ok=True)
            payload = zf.read(info)
            if stat.S_ISLNK(mode):
                if os.path.lexists(target):
                    os.remove(target)
                os.symlink(payload.decode("utf-8", "replace"), target)
            else:
                with open(target, "wb") as f:
                    f.write(payload)
                if mode:
                    os.chmod(target, mode & 0o7777)


def pack_dir(src, out):
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as zf:
        for dirpath, dirnames, filenames in os.walk(src):
            dirnames.sort()
            rel_dir = os.path.relpath(dirpath, src)
            if rel_dir != ".":
                zi = zipfile.ZipInfo(rel_dir.replace(os.sep, "/") + "/")
                zi.create_system = 3
                zi.external_attr = (stat.S_IFDIR | 0o755) << 16
                zf.writestr(zi, b"")
            for name in sorted(filenames):
                full = os.path.join(dirpath, name)
                arc = os.path.relpath(full, src).replace(os.sep, "/")
                st = os.lstat(full)
                if stat.S_ISLNK(st.st_mode):
                    zi = zipfile.ZipInfo(arc)
                    zi.create_system = 3
                    zi.external_attr = (stat.S_IFLNK | 0o755) << 16
                    zf.writestr(zi, os.readlink(full))
                    continue
                zi = zipfile.ZipInfo(
                    arc,
                    date_time=time.localtime(st.st_mtime)[:6],
                )
                zi.create_system = 3
                zi.external_attr = (st.st_mode & 0xFFFF) << 16
                zi.compress_type = zipfile.ZIP_DEFLATED
                with open(full, "rb") as f:
                    zf.writestr(zi, f.read())


# ---------------------------------------------------------------- 签名

def have(tool):
    return shutil.which(tool) is not None


def sign_app(app_dir, mode, log):
    if mode == "none":
        log("跳过重签（--sign none）")
        return
    if mode == "auto":
        if have("ldid"):
            mode = "ldid"
        elif have("codesign"):
            mode = "codesign"
        else:
            log("!! 未找到 ldid / codesign，无法重签；安装到设备前请自行签名")
            return

    if mode == "codesign" and sys.platform != "darwin":
        log("!! codesign 仅 macOS 可用，改用 ldid")
        mode = "ldid"

    ent_path = None
    ent_text = None
    if mode == "codesign":
        try:
            r = subprocess.run(
                ["codesign", "-d", "--entitlements", ":-", app_dir],
                capture_output=True, text=True)
            if "<?xml" in (r.stdout or "") or "<plist" in (r.stdout or ""):
                ent_text = r.stdout
                ent_path = os.path.join(tempfile.gettempdir(), "ipafixer-ent.plist")
                with open(ent_path, "w") as f:
                    f.write(ent_text)
        except Exception:
            ent_path = None

    if mode == "codesign":
        fw_root = os.path.join(app_dir, "Frameworks")
        targets = []
        if os.path.isdir(fw_root):
            for name in sorted(os.listdir(fw_root)):
                p = os.path.join(fw_root, name)
                if name.endswith((".framework", ".dylib")):
                    targets.append(p)
        for t in targets:
            cmd = ["codesign", "--force", "--sign", "-", "--timestamp=none"]
            if ent_path:
                cmd += ["--entitlements", ent_path]
            subprocess.run(cmd + [t], check=False, capture_output=True)
        cmd = ["codesign", "--force", "--sign", "-", "--timestamp=none"]
        if ent_path:
            cmd += ["--entitlements", ent_path]
        r = subprocess.run(cmd + [app_dir], capture_output=True, text=True)
        if r.returncode != 0:
            log("!! codesign 失败: %s" % (r.stderr or r.stdout).strip()[:300])
        else:
            log("已用 codesign ad-hoc 重签")
    else:
        ent_arg = "-S" + ent_path if ent_path else "-S"
        count = 0
        for path in iter_macho_files(app_dir):
            r = subprocess.run(["ldid", ent_arg, path], capture_output=True, text=True)
            if r.returncode == 0:
                count += 1
        log("已用 ldid 重签 %d 个 Mach-O" % count)


# ---------------------------------------------------------------- 主流程

def patterns_from_crash(path):
    """从 .ips / 崩溃日志里抽 Symbol not found 的符号名。"""
    if path == "-":
        text = sys.stdin.read()
    else:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            text = f.read()
    out = []
    for m in re.finditer(r"Symbol not found:\s*([A-Za-z0-9_$.]+)", text):
        sym = m.group(1).strip()
        if sym and sym not in out:
            out.append(sym)
    built = re.search(r"built for iOS ([0-9.]+)", text)
    return out, (built.group(1) if built else None)


def fix_ipa(args):
    ipa = os.path.abspath(args.ipa)
    out = os.path.abspath(args.output)
    if not os.path.isfile(ipa):
        raise FixError("找不到输入文件: %s" % ipa)
    target = parse_version(args.minos)
    patterns = []
    if not args.no_default_weak:
        patterns.extend(DEFAULT_SYMBOL_PATTERNS)
    patterns.extend(args.weak_symbol or [])
    if args.weak_all:
        patterns = ["*"]
    if args.from_crash:
        found, built = patterns_from_crash(args.from_crash)
        for s in found:
            if s not in patterns and not any(pat in s for pat in patterns):
                patterns.append(s)
        if built:
            print("崩溃日志显示该包是为 iOS %s 构建的，缺失符号 %d 个" % (built, len(found)))

    log_lines = []

    def log(msg):
        log_lines.append(msg)
        print(msg, flush=True)

    log("输入: %s" % ipa)
    log("目标 minos: %s   弱化模式: %s" % (format_version(target), ", ".join(patterns) or "(不弱化)"))

    tmp = tempfile.mkdtemp(prefix="ipafixer-")
    work = os.path.join(tmp, "x")
    try:
        os.makedirs(work)
        log("解包中 ...")
        unpack_ipa(ipa, work)
        payload = os.path.join(work, "Payload")
        apps = []
        if os.path.isdir(payload):
            apps = [os.path.join(payload, d) for d in sorted(os.listdir(payload))
                    if d.endswith(".app")]
        if not apps:
            apps = [os.path.join(work, d) for d in sorted(os.listdir(work))
                    if d.endswith(".app")]
        if not apps:
            raise FixError("IPA 里没找到 .app（期望 Payload/*.app）")
        if len(apps) > 1:
            log("!! 发现多个 .app，逐个处理")

        stats = {"files": 0, "minos": 0, "weak": 0}
        touched = []
        for app in apps:
            log("")
            log("== %s" % os.path.relpath(app, work))
            for path in iter_macho_files(app):
                rel = os.path.relpath(path, work)
                try:
                    macho = MachOFile(path)
                except FixError as e:
                    log("  - %s 跳过: %s" % (rel, e))
                    continue
                notes = []
                weak_names = set()
                minos_changed = False
                for sl in macho.slices:
                    before = sl.read_minos()
                    if before:
                        log("  [%s] %s  %s" % (
                            sl.arch, rel,
                            ", ".join("%s=%s" % (k, format_version(v)) for k, v in before)))
                    sl_notes = []
                    if sl.set_minos(target, target, sl_notes):
                        minos_changed = True
                    if patterns:
                        weak_names.update(sl.patch_chained_imports(patterns, sl_notes))
                        weak_names.update(sl.patch_bind_opcodes(patterns, sl_notes))
                        weak_names.update(sl.patch_symtab(patterns, sl_notes))
                    for n in sl_notes:
                        notes.append("[%s] %s" % (sl.arch, n))
                for n in notes:
                    log("      " + n)
                if minos_changed or weak_names:
                    stats["files"] += 1
                    stats["minos"] += 1 if minos_changed else 0
                    stats["weak"] += len(weak_names)
                    touched.append(path)
                    if args.dry_run:
                        log("      (dry-run，不写入)")
                    else:
                        macho.save()

        if args.dry_run:
            log("")
            log("dry-run 结束，未生成输出文件。")
            return 0

        if stats["files"] == 0:
            log("")
            log("没有需要修改的 Mach-O，输出将是原包的拷贝。")

        log("")
        log("复查 ...")
        verify_files(touched, target, log)

        log("")
        log("重签阶段 ...")
        for app in apps:
            sign_app(app, args.sign, log)

        log("打包中 ...")
        if os.path.exists(out):
            os.remove(out)
        os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
        pack_dir(work, out)
        size = os.path.getsize(out)
        log("")
        log("完成: %s (%.1f MB)" % (out, size / 1024.0 / 1024.0))
        log("改动: %d 个二进制, %d 处 minos, %d 个符号弱化" % (
            stats["files"], stats["minos"], stats["weak"]))
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def verify_files(paths, target, log):
    """打包前复查：minos 是否都不高于目标值。"""
    bad = 0
    checked = 0
    for path in paths:
        try:
            m = MachOFile(path)
        except FixError:
            continue
        for sl in m.slices:
            vals = sl.read_minos()
            checked += 1
            for kind, v in vals:
                if v > target:
                    bad += 1
                    log("!! 校验失败 %s [%s] %s=%s" % (
                        os.path.basename(path), sl.arch, kind, format_version(v)))
            if not vals:
                log("   注意 %s [%s] 没有 LC_BUILD_VERSION" % (
                    os.path.basename(path), sl.arch))
    if bad == 0:
        log("校验通过：%d 个切片 minos 均 <= %s" % (checked, format_version(target)))
    return bad == 0


def main(argv=None):
    p = argparse.ArgumentParser(
        description="修复因高版本 iOS SDK 导致 dyld 启动崩溃的 IPA（降 minos + 弱化缺失符号）")
    p.add_argument("-i", "--ipa", required=True, help="输入 .ipa")
    p.add_argument("-o", "--output", help="输出 .ipa（默认 <name>-fixed.ipa）")
    p.add_argument("--minos", default="17.0", help="目标最低系统版本，默认 17.0")
    p.add_argument("--weak-all", action="store_true",
                   help="宽松模式：弱化全部未定义符号；此时忽略 --weak-symbol")
    p.add_argument("--weak-symbol", action="append", metavar="PATTERN",
                   help="额外要弱化的符号子串，可多次使用；默认 MTL / os_sync_ / GlassEffect")
    p.add_argument("--from-crash", metavar="FILE",
                   help="直接从 .ips/崩溃日志读取缺失符号（- 表示 stdin）")
    p.add_argument("--no-default-weak", action="store_true",
                   help="不使用默认符号规则")
    p.add_argument("--sign", choices=["auto", "none", "ldid", "codesign"], default="auto",
                   help="重签方式，默认 auto（优先 ldid，其次 codesign）")
    p.add_argument("--dry-run", action="store_true", help="只分析不写文件")
    p.add_argument("-v", "--verbose", action="store_true")
    args = p.parse_args(argv)
    if not args.output:
        base, _ = os.path.splitext(args.ipa)
        args.output = base + "-fixed.ipa"
    try:
        return fix_ipa(args)
    except FixError as e:
        print("错误: %s" % e, file=sys.stderr)
        return 2
    except OSError as e:
        print("错误: %s" % e, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
