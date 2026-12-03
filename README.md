# ipafixer

修复那种**在 `main` 之前就被 dyld 打死**的 IPA：用高版本 iOS SDK 编译、部署目标写成了新系统，结果在旧系统上一启动就闪退。

典型崩溃报告长这样：

```
"termination" : {"code":4,"namespace":"DYLD","indicator":"Symbol missing",
  "reasons":[
    "Symbol not found: _OBJC_CLASS_$_MTL4LibraryDescriptor",
    "Referenced from: ... /DmIOS.app/DmIOS (built for iOS 26.0 which is newer than running OS)",
    "Expected in: /System/Library/Frameworks/Metal.framework/Metal"]}
```

`EXC_CRASH / SIGABRT`，栈顶是 `dyld4::prepare` → `dyld4::halt`，一行 App 代码都没跑。

## 它改什么

只做两件事，全部是**等长原地修改**：不移动段、不改变文件大小、不碰 `__LINKEDIT` 布局。

| # | 改动 | 位置 |
|---|---|---|
| 1 | `minos` 降到目标版本（默认 17.0） | `LC_BUILD_VERSION`，以及旧的 `LC_VERSION_MIN_IPHONEOS` |
| 2 | 把目标符号从硬导入改成弱导入 | `LC_DYLD_CHAINED_FIXUPS` 的 imports 表（bit 8 / bit 16）、`LC_DYLD_INFO(_ONLY)` 的 bind opcode flag、`LC_SYMTAB` 的 `n_desc` `N_WEAK_REF` |

默认弱化名字里含 `MTL`、`os_sync_`、`GlassEffect` 的导入（这几族是 iOS 18/26 才加的 API，
其中 Metal 4 的类名并不都带 `MTL4` 前缀，比如 `MTLResidencySetDescriptor`，所以按 `MTL` 整族匹配）。
网页版的「宽松模式」默认开启，等于一次性弱化全部未定义符号。

## 为什么两个都要改

dyld 是分两步判死的：

1. 先比版本。`minos` 26.0 > 运行系统 17.0.2，直接判定「不为这台机器构建」，连符号都不查。
2. 版本过了才做绑定。`MTL4LibraryDescriptor` 是 iOS 26 才有的 Metal 4 类，17 的 `Metal.framework` 里没有；非弱导入 → `Symbol not found` → 同样 halt。

只改其中一个，崩溃依旧，只是理由换成另一个。所以必须同时处理。改成弱导入后 dyld 会把指针填 0，只要运行时不走 Metal 4 那条分支，App 就能正常起来。

## 用法

### 在线版（不用装东西）

<https://a1f2c3039289e113e.app.workbuddy.host/?sharecode=35ANZJEQ5F>

iPhone 用 Safari 打开，选 IPA →（可选）再选崩溃日志 → 点「开始修复」→ 下载 `xxx-fixed.ipa`。全程在浏览器本地跑，文件不上传（流式重打包，只解压真正要改的 Mach-O）。

第二个选择框丢 `.ips` 进去，会自动读出 `Symbol not found: xxx` 和设备的 iOS 版本，填到符号列表、并把目标系统切到对应大版本，不用手抄符号名。

注意：网页版**不签名**。装到越狱设备用 TrollStore / AppSync Unified，否则会被 AMFI 拒。需要带签名的包，用下面的 Python 版在 Mac 上跑 `--sign codesign`。

### 一轮修不好是正常的

高版本 SDK 编出来的包通常不止缺一个符号。dyld 一次只报一个，所以是逐个剥的：

| 轮次 | 日志关键词 | 说明 |
|---|---|---|
| 第 1 轮 | `built for iOS 26.0` + `MTL4LibraryDescriptor` | 版本 + 符号两处都不对 |
| 第 2 轮 | 只剩 `Symbol not found: _os_sync_wait_on_address` | 版本这关已经过了，说明第 1 步生效 |

把新日志丢回工具再跑一遍即可（修原包或修上一步的产物都行，已降过的 minos 会自动跳过）。
不想一轮一轮来，就勾「宽松模式」（网页版默认已勾）/ 传 `--weak-all`，一次性放过全部缺失符号 ——
符号在系统里存在时弱导入不影响行为，不存在时至少不再阻断启动。这是把 N 轮压成 1 轮的唯一办法。

### 命令行版（可签名）

零依赖，只要 Python 3.8+：

```bash
python3 ipafixer.py -i DmIOS.ipa -o DmIOS-17.ipa
```

实际输出：

```
输入: /tmp/DmIOS.ipa
目标 minos: 17.0.0   弱化模式: MTL4
解包中 ...

== Payload/DmIOS.app
  [arm64] Payload/DmIOS.app/DmIOS  LC_BUILD_VERSION=26.0.0
      [arm64] LC_BUILD_VERSION minos 26.0.0 -> 17.0.0
      [arm64] weak _OBJC_CLASS_$_MTL4LibraryDescriptor  (chained-fixups)
      [arm64] weak _MTL4CommandQueue                    (chained-fixups)
  [arm64] Payload/DmIOS.app/Frameworks/Helper.framework/Helper ...

复查 ...
校验通过：3 个切片 minos 均 <= 17.0.0

重签阶段 ...
已用 ldid 重签 2 个 Mach-O
打包中 ...

完成: DmIOS-17.ipa (128.4 MB)
改动: 2 个二进制, 2 处 minos, 4 个符号弱化
```

先在设备上确认崩溃原因，再跑：

```bash
# 只看分析结果，不写文件
python3 ipafixer.py -i DmIOS.ipa --dry-run

# 直接把崩溃日志喂进去，自动读缺失符号（.ips / .txt 都行，- 表示 stdin）
python3 ipafixer.py -i DmIOS.ipa -o DmIOS-17.ipa --from-crash DmIOS-2026-12-03-235349.txt

# 目标更低（例如 iPhone 7 之类的 15.x 设备）
python3 ipafixer.py -i app.ipa -o app-15.ipa --minos 15.0

# 除了 MTL4，再弱化别的 iOS 26 新符号（看崩溃日志里的 Symbol not found 逐个加）
python3 ipafixer.py -i app.ipa --weak-symbol GlassEffect --weak-symbol NSGlass

# 在 Mac 上用 Xcode 的 codesign 重签（会顺带保留原 entitlements）
python3 ipafixer.py -i app.ipa --sign codesign
```

`fix.sh` 只是 `python3 ipafixer.py` 的壳，仓库里拉下来没有执行位：

```bash
sh fix.sh -i DmIOS.ipa -o DmIOS-17.ipa
```

macOS 上更省事：双击 `fix.command`，选 IPA，自动修复 + `codesign` ad-hoc 重签，输出到同目录。

### 参数

| 参数 | 说明 |
|---|---|
| `-i, --ipa` | 输入 IPA |
| `-o, --output` | 输出路径，默认 `<原名>-fixed.ipa` |
| `--minos` | 目标最低系统版本，默认 `17.0` |
| `--weak-symbol PATTERN` | 追加要弱化的符号子串，可重复；默认已含 `MTL4`、`os_sync_` |
| `--weak-all` | 宽松模式：弱化全部未定义符号。符号本来就存在时不影响行为，适合一次性排掉多个缺失符号 |
| `--from-crash FILE` | 从 `.ips` / 崩溃日志里自动提取 `Symbol not found` 的符号 |
| `--no-default-weak` | 去掉默认的 `MTL4` / `os_sync_` 规则，只用自己给的 |
| `--sign auto\|none\|ldid\|codesign` | 重签方式，默认 `auto`（优先 ldid，其次 codesign） |
| `--dry-run` | 只分析，不落盘 |

## 签名与安装

改过 `__TEXT` 之后原签名必然失效，不重签会被 AMFI 直接杀掉（`Code Signature Invalid`，另一种闪退）。

- **越狱设备（Dopamine / rootless）**：`--sign ldid`，或者干脆 `--sign none`，交给 TrollStore / AppSync Unified 在安装时重签。
- **macOS**：`--sign codesign`，ad-hoc 签名并沿用原 entitlements。
- **未越狱 + 非 TrollStore 支持版本**：装不上，这是签名体系决定的，跟本工具无关。

## 边界

- **加密的商店包**（App Store 下载、带 FairPlay）不能直接改，得先解密（frida-ios-dump、`bagbak` 等）。
- 弱导入只保证**加载**通过。如果 App 启动后真的实例化了 `MTL4*` 对象，仍然会崩，那种情况只能换 iOS 26 设备或让开发者提供低版本构建。
- 只降 `minos`，不动 `sdk` 字段，也不动 `Info.plist` 的 `MinimumOSVersion`（安装校验用，越狱环境无关）。
- 所有修改都是等长的，但**不要**反复对已经签过名的包二次运行；先 `--sign none` 改，再统一签。

## 自测

仓库自带一套合成 Mach-O 的测试（不需要 Xcode、不需要真机）：

```bash
python3 -m unittest discover -s tests -v
```

覆盖：minos 下降、sdk 不变、chained imports 的 weak 位、bind opcode 的 `0x40 → 0x41`、symtab 的 `n_desc`、fat 双切片、文件长度不变、幂等、IPA 端到端（含可执行权限保留）。

## 手工核对

```bash
# 看版本
vtool -show-build Payload/App.app/App
# 看还有哪些新系统专属符号
nm -u Payload/App.app/App | grep -E "MTL4|Glass"
# 看链接了哪些框架
otool -L Payload/App.app/App
```

## License

MIT
