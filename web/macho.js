// Mach-O 修补核心（浏览器 / Node 通用）
// 与 ipafixer.py 保持同一套逻辑：降 minos + 把目标符号改为弱导入。

export const MH_MAGIC_64 = 0xfeedfacf;
export const FAT_MAGIC = 0xcafebabe;
export const FAT_MAGIC_64 = 0xcafebabf;

const LC_SYMTAB = 0x02;
const LC_DYLD_INFO = 0x22;
const LC_DYLD_INFO_ONLY = 0x80000022;
const LC_BUILD_VERSION = 0x32;
const LC_VERSION_MIN_IPHONEOS = 0x25;
const LC_DYLD_CHAINED_FIXUPS = 0x80000034;

const N_WEAK_REF = 0x0040;
const N_TYPE = 0x0e;
const N_UNDF = 0x00;
const N_EXT = 0x01;

const BIND_SYMBOL_FLAGS_WEAK_IMPORT = 0x01;

const TD = new TextDecoder();

// patterns 里出现 "*" 表示全部未定义符号都弱化（宽松模式）
function matches(patterns, name) {
  for (const p of patterns) {
    if (p === "*" || name.includes(p)) return true;
  }
  return false;
}

export function isMachO(bytes) {
  if (bytes.length < 8) return false;
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const le = dv.getUint32(0, true);
  const be = dv.getUint32(0, false);
  return le === MH_MAGIC_64 || be === FAT_MAGIC || be === FAT_MAGIC_64;
}

export function parseVersion(text) {
  const parts = String(text).trim().split(".").map((x) => parseInt(x, 10) || 0);
  while (parts.length < 3) parts.push(0);
  return (parts[0] << 16) | (parts[1] << 8) | parts[2];
}

export function formatVersion(p) {
  return `${(p >>> 16) & 0xff}.${(p >>> 8) & 0xff}.${p & 0xff}`;
}

function cstr(bytes, off, limit) {
  let end = off;
  const stop = Math.min(limit ?? bytes.length, bytes.length);
  while (end < stop && bytes[end] !== 0) end++;
  return TD.decode(bytes.subarray(off, end));
}

function uleb(bytes, off) {
  let result = 0;
  let shift = 0;
  let n = 0;
  for (;;) {
    if (off + n >= bytes.length) return [result, n];
    const b = bytes[off + n++];
    result |= (b & 0x7f) << shift;
    if (!(b & 0x80)) break;
    shift += 7;
    if (shift > 35) break;
  }
  return [result >>> 0, n];
}

function sleb(bytes, off) {
  let result = 0;
  let shift = 0;
  let n = 0;
  for (;;) {
    if (off + n >= bytes.length) return [result, n];
    const b = bytes[off + n++];
    result |= (b & 0x7f) << shift;
    shift += 7;
    if (!(b & 0x80)) {
      if (b & 0x40) result -= 1 << shift;
      break;
    }
    if (shift > 35) break;
  }
  return [result, n];
}

class Slice {
  constructor(dv, bytes, base, size) {
    this.dv = dv;
    this.bytes = bytes;
    this.base = base;
    this.size = size;
  }

  u32(off) {
    return this.dv.getUint32(this.base + off, true);
  }

  setU32(off, v) {
    this.dv.setUint32(this.base + off, v >>> 0, true);
  }

  commands() {
    const out = [];
    const ncmds = this.u32(16);
    let off = 32;
    for (let i = 0; i < ncmds; i++) {
      if (off + 8 > this.size) break;
      const cmd = this.u32(off);
      const cmdsize = this.u32(off + 4);
      if (cmdsize < 8) break;
      out.push([cmd, cmdsize, off]);
      off += cmdsize;
    }
    return out;
  }

  buildVersions() {
    const out = [];
    for (const [cmd, cmdsize, off] of this.commands()) {
      if (cmd === LC_BUILD_VERSION && cmdsize >= 24) out.push([off, off + 12, "LC_BUILD_VERSION"]);
      else if (cmd === LC_VERSION_MIN_IPHONEOS && cmdsize >= 16) out.push([off, off + 8, "LC_VERSION_MIN_IPHONEOS"]);
    }
    return out;
  }

  readMinos() {
    return this.buildVersions().map(([off, minosOff, kind]) => [kind, this.u32(minosOff)]);
  }

  setMinos(target, notes) {
    let changed = false;
    for (const [, minosOff, kind] of this.buildVersions()) {
      const old = this.u32(minosOff);
      if (old <= target) {
        notes.push(`${kind} minos 已是 ${formatVersion(old)}，跳过`);
        continue;
      }
      this.setU32(minosOff, target);
      notes.push(`${kind} minos ${formatVersion(old)} -> ${formatVersion(target)}`);
      changed = true;
    }
    return changed;
  }

  patchChained(patterns, notes) {
    const hits = [];
    for (const [cmd, cmdsize, off] of this.commands()) {
      if (cmd !== LC_DYLD_CHAINED_FIXUPS || cmdsize < 16) continue;
      const dataoff = this.u32(off + 8);
      const datasize = this.u32(off + 12);
      if (!datasize) continue;
      const h = this.base + dataoff;
      const ver = this.dv.getUint32(h, true);
      const importsOff = this.dv.getUint32(h + 8, true);
      const symbolsOff = this.dv.getUint32(h + 12, true);
      const count = this.dv.getUint32(h + 16, true);
      const ifmt = this.dv.getUint32(h + 20, true);
      const sfmt = this.dv.getUint32(h + 24, true);
      if (ifmt < 1 || ifmt > 3) {
        notes.push(`未知 chained imports_format=${ifmt}，跳过`);
        continue;
      }
      const pool = this.bytes.subarray(h + symbolsOff, h + datasize);
      if (sfmt !== 0) {
        notes.push("符号池为压缩格式，浏览器版暂不支持，跳过该二进制");
        continue;
      }
      const entrySize = ifmt === 3 ? 8 : 4;
      for (let i = 0; i < count; i++) {
        const e = h + importsOff + i * entrySize;
        if (e + entrySize > h + datasize) break;
        let nameOff;
        let weak;
        if (ifmt === 3) {
          const low = this.dv.getUint32(e, true);
          weak = (low & 0x10000) !== 0;
          nameOff = this.dv.getUint32(e + 4, true);
          if (!weak) {
            // 继续在下面判断
          }
          if (nameOff >= pool.length) continue;
          const name = cstr(pool, nameOff);
          if (!matches(patterns, name)) continue;
          if (weak) {
            hits.push([name, "已弱导入"]);
            continue;
          }
          this.dv.setUint32(e, low | 0x10000, true);
          hits.push([name, "chained-fixups"]);
        } else {
          const v = this.dv.getUint32(e, true);
          weak = (v & 0x100) !== 0;
          nameOff = (v >>> 9) & 0x7fffff;
          if (nameOff >= pool.length) continue;
          const name = cstr(pool, nameOff);
          if (!matches(patterns, name)) continue;
          if (weak) {
            hits.push([name, "已弱导入"]);
            continue;
          }
          this.dv.setUint32(e, v | 0x100, true);
          hits.push([name, "chained-fixups"]);
        }
      }
    }
    for (const [name, how] of hits) notes.push(`weak ${name}  (${how})`);
    return hits.filter(([, how]) => how !== "已弱导入").map(([n]) => n);
  }

  patchBind(patterns, notes) {
    const changed = [];
    for (const [cmd, cmdsize, off] of this.commands()) {
      if ((cmd !== LC_DYLD_INFO && cmd !== LC_DYLD_INFO_ONLY) || cmdsize < 48) continue;
      const streams = [
        [this.u32(off + 16), this.u32(off + 20)],
        [this.u32(off + 32), this.u32(off + 36)],
      ];
      for (const [startRel, size] of streams) {
        if (!size) continue;
        this.scanBind(this.base + startRel, size, patterns, changed, notes);
      }
    }
    return changed;
  }

  scanBind(start, size, patterns, changed, notes) {
    const b = this.bytes;
    let i = 0;
    while (i < size) {
      const op = b[start + i] & 0xf0;
      const imm = b[start + i] & 0x0f;
      if (op === 0x00 || op === 0x10 || op === 0x30 || op === 0x50 ||
          op === 0x90 || op === 0xb0) {
        i += 1;
      } else if (op === 0x20) {
        i += 1 + uleb(b, start + i + 1)[1];
      } else if (op === 0x40) {
        const end = b.indexOf(0, start + i + 1);
        if (end < 0 || end >= start + size) break;
        const name = TD.decode(b.subarray(start + i + 1, end));
        if (matches(patterns, name) &&
            !(imm & BIND_SYMBOL_FLAGS_WEAK_IMPORT)) {
          b[start + i] |= BIND_SYMBOL_FLAGS_WEAK_IMPORT;
          if (!changed.includes(name)) {
            changed.push(name);
            notes.push(`weak ${name}  (bind-opcodes)`);
          }
        }
        i = end - start + 1;
      } else if (op === 0x60) {
        i += 1 + sleb(b, start + i + 1)[1];
      } else if (op === 0x70 || op === 0x80 || op === 0xa0) {
        i += 1 + uleb(b, start + i + 1)[1];
      } else if (op === 0xc0) {
        const n1 = uleb(b, start + i + 1)[1];
        const n2 = uleb(b, start + i + 1 + n1)[1];
        i += 1 + n1 + n2;
      } else {
        break;
      }
    }
  }

  patchSymtab(patterns, notes) {
    const changed = [];
    for (const [cmd, cmdsize, off] of this.commands()) {
      if (cmd !== LC_SYMTAB || cmdsize < 24) continue;
      const symoff = this.u32(off + 8);
      const nsyms = this.u32(off + 12);
      const stroff = this.u32(off + 16);
      const strsize = this.u32(off + 20);
      if (!symoff || !nsyms) continue;
      for (let i = 0; i < nsyms; i++) {
        const entry = this.base + symoff + i * 16;
        if (entry + 16 > this.bytes.length) break;
        const nStrx = this.dv.getUint32(entry, true);
        const nType = this.dv.getUint8(entry + 4);
        let nDesc = this.dv.getUint16(entry + 6, true);
        if ((nType & N_TYPE) !== N_UNDF || !(nType & N_EXT)) continue;
        if (!nStrx || nStrx >= strsize) continue;
        const name = cstr(this.bytes, this.base + stroff + nStrx, this.base + stroff + strsize);
        if (!matches(patterns, name)) continue;
        if (nDesc & N_WEAK_REF) continue;
        nDesc |= N_WEAK_REF;
        this.dv.setUint16(entry + 6, nDesc, true);
        changed.push(name);
        notes.push(`weak ${name}  (symtab n_desc)`);
      }
    }
    return changed;
  }
}

export function patchMachO(input, { minos, patterns }) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const slices = [];
  const be = dv.getUint32(0, false);
  if (be === FAT_MAGIC || be === FAT_MAGIC_64) {
    const n = dv.getUint32(4, false);
    if (n > 64) throw new Error("fat 头异常");
    const entrySize = be === FAT_MAGIC ? 20 : 32;
    let off = 8;
    for (let i = 0; i < n; i++) {
      const sOff = be === FAT_MAGIC ? dv.getUint32(off + 8, false) : Number(dv.getBigUint64(off + 8, false));
      const sSize = be === FAT_MAGIC ? dv.getUint32(off + 12, false) : Number(dv.getBigUint64(off + 16, false));
      slices.push(new Slice(dv, bytes, sOff, sSize));
      off += entrySize;
    }
  } else {
    slices.push(new Slice(dv, bytes, 0, bytes.length));
  }

  const notes = [];
  const weak = new Set();
  let minosChanged = false;
  const archs = [];
  for (const sl of slices) {
    const before = sl.readMinos();
    const cputype = dv.getInt32(sl.base + 4, true);
    const cpusub = dv.getInt32(sl.base + 8, true);
    archs.push(cputype === 0x0100000c ? ((cpusub & 0xff) === 2 ? "arm64e" : "arm64") : `cpu${cputype}`);
    const slNotes = [];
    if (before.length) {
      slNotes.push(`minos 现状 ${before.map(([k, v]) => `${k}=${formatVersion(v)}`).join(", ")}`);
    }
    if (sl.setMinos(minos, slNotes)) minosChanged = true;
    for (const n of sl.patchChained(patterns, slNotes)) weak.add(n);
    for (const n of sl.patchBind(patterns, slNotes)) weak.add(n);
    for (const n of sl.patchSymtab(patterns, slNotes)) weak.add(n);
    const arch = archs[archs.length - 1];
    for (const n of slNotes) notes.push(`[${arch}] ${n}`);
  }
  return { bytes, changed: minosChanged || weak.size > 0, minosChanged, weak: [...weak], notes, archs };
}
