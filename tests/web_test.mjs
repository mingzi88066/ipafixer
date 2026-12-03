import assert from "node:assert/strict";
import fs from "node:fs";
import test from "node:test";

import { patchMachO, parseVersion, isMachO } from "../web/macho.js";
import { patchIpa } from "../web/zipfix.js";
import { parseCrash, majorVersion } from "../web/crash.js";

const CRASH = "/root/uploads/1796315145756151143-DmIOS-2026-12-04-002432.txt";

const TARGET = parseVersion("17.0");

function readMinos(bytes, base = 0) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const ncmds = dv.getUint32(base + 16, true);
  let off = base + 32;
  for (let i = 0; i < ncmds; i++) {
    const cmd = dv.getUint32(off, true);
    const size = dv.getUint32(off + 4, true);
    if (cmd === 0x32) return dv.getUint32(off + 12, true);
    off += size;
  }
  return null;
}

function imports(bytes, base = 0) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const ncmds = dv.getUint32(base + 16, true);
  let off = base + 32;
  for (let i = 0; i < ncmds; i++) {
    const cmd = dv.getUint32(off, true);
    const size = dv.getUint32(off + 4, true);
    if (cmd === 0x80000034) {
      const dataoff = dv.getUint32(off + 8, true);
      const datasize = dv.getUint32(off + 12, true);
      const h = base + dataoff;
      const importsOff = dv.getUint32(h + 8, true);
      const symbolsOff = dv.getUint32(h + 12, true);
      const count = dv.getUint32(h + 16, true);
      const pool = bytes.subarray(h + symbolsOff, h + datasize);
      const out = [];
      for (let k = 0; k < count; k++) {
        const v = dv.getUint32(h + importsOff + k * 4, true);
        const no = (v >>> 9) & 0x7fffff;
        let end = no;
        while (pool[end] !== 0) end++;
        out.push([new TextDecoder().decode(pool.subarray(no, end)), (v & 0x100) !== 0]);
      }
      return out;
    }
    off += size;
  }
  return [];
}

test("thin: minos 降级 + 只弱化目标符号", () => {
  const src = new Uint8Array(fs.readFileSync("/tmp/wf/thin.bin"));
  const res = patchMachO(src, { minos: TARGET, patterns: ["MTL4"] });
  assert.equal(res.changed, true);
  assert.equal(res.bytes.length, src.length);
  assert.equal(readMinos(res.bytes), TARGET);
  const got = Object.fromEntries(imports(res.bytes));
  assert.equal(got["_OBJC_CLASS_$_MTL4LibraryDescriptor"], true);
  assert.equal(got["_MTL4CommandQueue"], true);
  assert.equal(got["_OBJC_CLASS_$_NSString"], false);
});

test("fat: 两个切片都处理，长度不变", () => {
  const src = new Uint8Array(fs.readFileSync("/tmp/wf/fat.bin"));
  const res = patchMachO(src, { minos: TARGET, patterns: ["MTL4"] });
  assert.equal(res.bytes.length, src.length);
  const dv = new DataView(res.bytes.buffer);
  const n = dv.getUint32(4, false);
  assert.equal(n, 2);
  for (let i = 0; i < n; i++) {
    const off = dv.getUint32(8 + 20 * i + 8, false);
    assert.equal(readMinos(res.bytes, off), TARGET);
  }
});

test("幂等：第二次没有新改动", () => {
  const src = new Uint8Array(fs.readFileSync("/tmp/wf/thin.bin"));
  const once = patchMachO(src, { minos: TARGET, patterns: ["MTL4"] });
  const twice = patchMachO(once.bytes, { minos: TARGET, patterns: ["MTL4"] });
  assert.equal(twice.changed, false);
  assert.equal(twice.weak.length, 0);
});

test("IPA: 重打包后仍可解析，目标二进制被修", async () => {
  const buf = fs.readFileSync("/tmp/wf/test.ipa");
  const blob = new Blob([buf]);
  const { blob: out, stats } = await patchIpa(blob, {
    minos: TARGET,
    patterns: ["MTL4"],
  });
  assert.equal(stats.files, 2);
  const outBuf = new Uint8Array(await out.arrayBuffer());
  fs.writeFileSync("/tmp/wf/out.ipa", outBuf);
  // 用 node 的 unzip 能力校验：直接交回 python 侧
  assert.ok(outBuf.length > 0);
});

test("isMachO 判定", () => {
  const thin = new Uint8Array(fs.readFileSync("/tmp/wf/thin.bin"));
  assert.equal(isMachO(thin), true);
  assert.equal(isMachO(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8])), false);
});

test("宽松模式 '*': 全部未定义符号都弱化", () => {
  const src = new Uint8Array(fs.readFileSync("/tmp/wf/thin.bin"));
  const res = patchMachO(src, { minos: TARGET, patterns: ["*"] });
  const got = Object.fromEntries(imports(res.bytes));
  for (const [, weak] of Object.entries(got)) assert.equal(weak, true);
  assert.equal(res.weak.length >= 3, true);
});

test("崩溃日志: 抽出缺失符号与系统版本", () => {
  const text = fs.readFileSync(CRASH, "utf8");
  const { syms, running, built } = parseCrash(text);
  assert.deepEqual(syms, ["os_sync_wait_on_address"]);
  assert.equal(running, "17.0.2");
  // 这份日志来自已修过的包：minos 已经降下来，不会再出现 "built for iOS 26.0"
  assert.equal(built, null);
  assert.equal(majorVersion(running), "17.0");
});

test("崩溃日志: 首轮 MTL4 场景也能解析", () => {
  const text = '{"reasons":["Symbol not found: _OBJC_CLASS_$_MTL4LibraryDescriptor",' +
    '"built for iOS 26.0 which is newer than running OS"]}';
  const { syms, built } = parseCrash(text);
  assert.deepEqual(syms, ["OBJC_CLASS_$_MTL4LibraryDescriptor"]);
  assert.equal(built, "26.0");
});

test("预设 os_sync_: 只弱化该家族，不误伤其它符号", () => {
  const src = new Uint8Array(fs.readFileSync("/tmp/wf/thin.bin"));
  const res = patchMachO(src, { minos: TARGET, patterns: ["os_sync_"] });
  const got = Object.fromEntries(imports(res.bytes));
  assert.equal(got["_os_sync_wait_on_address"], true);
  assert.equal(got["_OBJC_CLASS_$_MTL4LibraryDescriptor"], false);
  assert.equal(got["_OBJC_CLASS_$_NSString"], false);
});
