// 在浏览器里直接改 IPA：流式解析 zip，只重打包被修改的 Mach-O，
// 其它条目按原始压缩数据搬运，避免整体解压到内存。
import { isMachO, patchMachO } from "./macho.js";

const SIG_LOCAL = 0x04034b50;
const SIG_CD = 0x02014b50;
const SIG_EOCD = 0x06054b50;

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[i] = c >>> 0;
  }
  return t;
})();

function crc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function u16(b, o) {
  return b[o] | (b[o + 1] << 8);
}
function u32(b, o) {
  return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
}

async function inflateRaw(blob) {
  const ds = new DecompressionStream("deflate-raw");
  const stream = blob.stream().pipeThrough(ds);
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

async function deflateRaw(bytes) {
  const cs = new CompressionStream("deflate-raw");
  const stream = new Blob([bytes]).stream().pipeThrough(cs);
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

function makeLocalHeader(nameBytes, method, crc, csize, usize) {
  const h = new Uint8Array(30 + nameBytes.length);
  const dv = new DataView(h.buffer);
  dv.setUint32(0, SIG_LOCAL, true);
  dv.setUint16(4, 20, true);
  dv.setUint16(6, 0x0800, true);
  dv.setUint16(8, method, true);
  dv.setUint16(10, 0, true);
  dv.setUint16(12, 0x21, true);
  dv.setUint32(14, crc, true);
  dv.setUint32(18, csize, true);
  dv.setUint32(22, usize, true);
  dv.setUint16(26, nameBytes.length, true);
  dv.setUint16(28, 0, true);
  h.set(nameBytes, 30);
  return h;
}

function makeCDEntry(e, method, crc, csize, usize, localOffset) {
  const h = new Uint8Array(46 + e.nameBytes.length + e.extra.length + e.comment.length);
  const dv = new DataView(h.buffer);
  dv.setUint32(0, SIG_CD, true);
  dv.setUint16(4, e.verMade, true);
  dv.setUint16(6, e.verNeed, true);
  dv.setUint16(8, 0x0800, true);
  dv.setUint16(10, method, true);
  dv.setUint16(12, e.modTime, true);
  dv.setUint16(14, e.modDate, true);
  dv.setUint32(16, crc, true);
  dv.setUint32(20, csize, true);
  dv.setUint32(24, usize, true);
  dv.setUint16(28, e.nameBytes.length, true);
  dv.setUint16(30, e.extra.length, true);
  dv.setUint16(32, e.comment.length, true);
  dv.setUint16(34, 0, true);
  dv.setUint16(36, e.intAttr, true);
  dv.setUint32(38, e.extAttr, true);
  dv.setUint32(42, localOffset, true);
  h.set(e.nameBytes, 46);
  h.set(e.extra, 46 + e.nameBytes.length);
  h.set(e.comment, 46 + e.nameBytes.length + e.extra.length);
  return h;
}

function candidateBinary(name) {
  if (!name.includes(".app/")) return false;
  const base = name.slice(name.lastIndexOf("/") + 1);
  if (!base) return false;
  if (base.endsWith(".dylib")) return true;
  return !base.includes(".");
}

export async function patchIpa(file, { minos, patterns, onProgress }) {
  const total = file.size;
  const tailLen = Math.min(total, 65557 + 22);
  const tail = new Uint8Array(await file.slice(total - tailLen).arrayBuffer());
  let eocd = -1;
  for (let i = tail.length - 22; i >= 0; i--) {
    if (u32(tail, i) === SIG_EOCD) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new Error("不是有效的 zip/ipa（找不到 EOCD）");
  const count = u16(tail, eocd + 10);
  const cdSize = u32(tail, eocd + 12);
  const cdOffset = u32(tail, eocd + 16);
  if (cdOffset === 0xffffffff || cdSize === 0xffffffff) throw new Error("不支持 zip64 的 IPA");

  const cd = new Uint8Array(await file.slice(cdOffset, cdOffset + cdSize).arrayBuffer());
  const entries = [];
  let p = 0;
  for (let i = 0; i < count; i++) {
    if (u32(cd, p) !== SIG_CD) break;
    const nameLen = u16(cd, p + 28);
    const extraLen = u16(cd, p + 30);
    const commentLen = u16(cd, p + 32);
    const nameBytes = cd.slice(p + 46, p + 46 + nameLen);
    entries.push({
      name: new TextDecoder().decode(nameBytes),
      nameBytes,
      verMade: u16(cd, p + 4),
      verNeed: u16(cd, p + 6),
      flags: u16(cd, p + 8),
      method: u16(cd, p + 10),
      modTime: u16(cd, p + 12),
      modDate: u16(cd, p + 14),
      crc: u32(cd, p + 16),
      csize: u32(cd, p + 20),
      usize: u32(cd, p + 24),
      intAttr: u16(cd, p + 36),
      extAttr: u32(cd, p + 38),
      localOffset: u32(cd, p + 42),
      extra: cd.slice(p + 46 + nameLen, p + 46 + nameLen + extraLen),
      comment: cd.slice(p + 46 + nameLen + extraLen, p + 46 + nameLen + extraLen + commentLen),
    });
    p += 46 + nameLen + extraLen + commentLen;
  }

  const parts = [];
  const cdParts = [];
  const logs = [];
  const stats = { files: 0, minos: 0, weak: 0, skipped: 0, weaks: [] };
  const weakSeen = new Set();
  let offset = 0;

  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (onProgress) onProgress(i / entries.length, `处理 ${e.name}`);
    const lh = new Uint8Array(await file.slice(e.localOffset, e.localOffset + 30).arrayBuffer());
    if (u32(lh, 0) !== SIG_LOCAL) throw new Error(`zip 结构损坏: ${e.name}`);
    const dataStart = e.localOffset + 30 + u16(lh, 26) + u16(lh, 28);
    const dataEnd = dataStart + e.csize;
    const rawBlob = file.slice(dataStart, dataEnd);

    let modified = false;
    let newCrc = e.crc;
    let newCsize = e.csize;
    let newUsize = e.usize;
    let dataBlob = rawBlob;

    if (candidateBinary(e.name) && e.usize > 32) {
      try {
        let bytes;
        if (e.method === 0) bytes = new Uint8Array(await rawBlob.arrayBuffer());
        else if (e.method === 8) bytes = await inflateRaw(rawBlob);
        else throw new Error("不支持的压缩方式");
        if (isMachO(bytes)) {
          const res = patchMachO(bytes, { minos, patterns });
          if (res.changed) {
            const comp = await deflateRaw(bytes);
            newCrc = crc32(bytes);
            newCsize = comp.length;
            newUsize = bytes.length;
            dataBlob = new Blob([comp]);
            modified = true;
            stats.files += 1;
            if (res.minosChanged) stats.minos += 1;
            stats.weak += res.weak.length;
            for (const n of res.weak) {
              if (!weakSeen.has(n)) { weakSeen.add(n); stats.weaks.push(n); }
            }
            logs.push(`== ${e.name}`);
            for (const n of res.notes) logs.push("   " + n);
          } else if (res.notes.length) {
            logs.push(`== ${e.name}（无需改动）`);
          }
        }
      } catch (err) {
        stats.skipped += 1;
        logs.push(`!! ${e.name} 跳过: ${err.message}`);
      }
    }

    const method = modified ? 8 : e.method;
    const header = makeLocalHeader(e.nameBytes, method, newCrc, newCsize, newUsize);
    parts.push(header);
    offset += header.length;
    const localOffset = offset - header.length;
    parts.push(dataBlob);
    offset += newCsize;
    cdParts.push(makeCDEntry(e, method, newCrc, newCsize, newUsize, localOffset));
    if (offset > 0xffffffff) throw new Error("输出超过 4GB，不支持");
  }

  const cdStart = offset;
  let cdLen = 0;
  for (const c of cdParts) {
    parts.push(c);
    cdLen += c.length;
  }
  const eocdOut = new Uint8Array(22);
  const dv = new DataView(eocdOut.buffer);
  dv.setUint32(0, SIG_EOCD, true);
  dv.setUint16(8, entries.length, true);
  dv.setUint16(10, entries.length, true);
  dv.setUint32(12, cdLen, true);
  dv.setUint32(16, cdStart, true);
  dv.setUint16(20, 0, true);
  parts.push(eocdOut);

  if (onProgress) onProgress(1, "打包完成");
  return { blob: new Blob(parts, { type: "application/octet-stream" }), stats, logs };
}
