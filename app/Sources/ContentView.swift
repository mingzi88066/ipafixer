import SwiftUI
import UniformTypeIdentifiers

struct ContentView: View {
    @State private var showPicker = false
    @State private var inputURL: URL?
    @State private var outputURL: URL?
    @State private var running = false
    @State private var status = "选择一个 .ipa，然后开始修复"
    @State private var logText = ""
    @State private var minosIndex = 0

    private let minosOptions: [(label: String, value: UInt32)] = [
        ("iOS 17.0", 0x00110000),
        ("iOS 16.0", 0x00100000),
        ("iOS 15.0", 0x000F0000),
        ("iOS 14.0", 0x000E0000),
    ]

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Button {
                        showPicker = true
                    } label: {
                        HStack(spacing: 10) {
                            Image(systemName: "doc.badge.plus")
                            Text(inputURL?.lastPathComponent ?? "选择 .ipa 文件")
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Spacer()
                            if inputURL != nil {
                                Image(systemName: "checkmark.circle.fill")
                                    .foregroundStyle(.green)
                            }
                        }
                    }
                    Picker("目标系统", selection: $minosIndex) {
                        ForEach(0..<minosOptions.count, id: \.self) { i in
                            Text(minosOptions[i].label).tag(i)
                        }
                    }
                } footer: {
                    Text("把 LC_BUILD_VERSION 的 minos 降到所选版本，并把 MTL4 等缺失符号改成弱导入。")
                }

                Section {
                    Button(action: start) {
                        HStack {
                            Spacer()
                            Text(running ? "处理中…" : "开始修复")
                                .fontWeight(.semibold)
                            Spacer()
                        }
                    }
                    .disabled(inputURL == nil || running)
                }

                if let out = outputURL {
                    Section {
                        ShareLink(item: out) {
                            Label("导出修复后的 IPA", systemImage: "square.and.arrow.up")
                        }
                    } footer: {
                        Text("未签名。越狱设备用 TrollStore / AppSync Unified 安装，或回 Mac 用 fix.command 走 codesign。")
                    }
                }

                Section("状态") {
                    Text(status)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }

                if !logText.isEmpty {
                    Section("日志") {
                        ScrollView {
                            Text(logText)
                                .font(.system(.caption2, design: .monospaced))
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .frame(maxHeight: 260)
                    }
                }
            }
            .navigationTitle("IPA Fixer")
        }
        .fileImporter(
            isPresented: $showPicker,
            allowedContentTypes: [.data],
            allowsMultipleSelection: false
        ) { result in
            switch result {
            case .success(let urls):
                if let u = urls.first {
                    inputURL = u
                    outputURL = nil
                    logText = ""
                    status = "已选择 \(u.lastPathComponent)"
                }
            case .failure(let err):
                status = "选择文件失败：\(err.localizedDescription)"
            }
        }
    }

    private func start() {
        guard let src = inputURL, !running else { return }
        running = true
        outputURL = nil
        logText = ""
        status = "读取并修复中，请保持 App 在前台…"
        let target = minosOptions[minosIndex].value
        let outName = "fixed-" + src.deletingPathExtension().lastPathComponent + ".ipa"

        DispatchQueue.global(qos: .userInitiated).async {
            let scoped = src.startAccessingSecurityScopedResource()
            defer { if scoped { src.stopAccessingSecurityScopedResource() } }

            let out = FileManager.default.temporaryDirectory.appendingPathComponent(outName)
            try? FileManager.default.removeItem(at: out)

            var buf = [CChar](repeating: 0, count: 65536)
            var files: Int32 = 0
            let rc = buf.withUnsafeMutableBufferPointer { p -> Int32 in
                ipa_fix(src.path, out.path, target, "MTL4", p.baseAddress, 65536, &files)
            }
            let text = String(cString: buf)

            DispatchQueue.main.async {
                running = false
                logText = text
                if rc == 0 {
                    outputURL = out
                    let attrs = try? FileManager.default.attributesOfItem(atPath: out.path)
                    let size = (attrs?[.size] as? NSNumber)?.intValue ?? 0
                    let mb = Double(size) / 1048576.0
                    status = String(format: "完成：改动 %d 个二进制，输出 %.1f MB", files, mb)
                } else if rc == -2 {
                    status = "失败：这不是有效的 zip/ipa，或使用了不支持的 zip64"
                } else {
                    status = "失败（code \(rc)），看下面的日志"
                }
            }
        }
    }
}
