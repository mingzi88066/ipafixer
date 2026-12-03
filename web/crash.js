// 崩溃日志（.ips / .txt）解析：抽出缺失符号与设备系统版本。
// 与 Python 版 patterns_from_crash 保持同等行为。

export function parseCrash(text) {
  const syms = [];
  const re = /Symbol not found:\s*([^\s"，,]+)/g;
  let m;
  while ((m = re.exec(text))) {
    const raw = m[1].replace(/[,."'\]）)]+$/, "");
    // dyld 输出的符号统一带下划线前缀，去掉后作为子串匹配更稳
    syms.push(raw.replace(/^_/, ""));
  }

  let running = null;
  const rv = /"train"\s*:\s*"iPhone OS ([0-9][0-9.]*)"/.exec(text) ||
             /"os_version"\s*:\s*"iPhone OS ([0-9][0-9.]*)"/.exec(text);
  if (rv) running = rv[1];

  const bv = /built for iOS ([0-9][0-9.]*)/.exec(text);

  const out = [...new Set(syms)].filter(Boolean);
  return { syms: out, running, built: bv ? bv[1] : null };
}

// 只取主版本，用于匹配下拉框（17.0.2 -> 17.0）
export function majorVersion(v) {
  const major = parseInt(String(v).split(".")[0], 10);
  return Number.isFinite(major) ? `${major}.0` : null;
}
