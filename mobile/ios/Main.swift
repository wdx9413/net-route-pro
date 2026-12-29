import Foundation
import SwiftUI
import UniformTypeIdentifiers
import NetworkExtension

final class Download: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
    func fetch(_ address: String) async throws -> [String] {
        guard let url = URL(string: address), url.scheme == "https", url.host != nil, url.user == nil else { throw Route.Failure.invalid }
        var request = URLRequest(url: url, timeoutInterval: 20)
        request.setValue("Clash.Meta/via-switch", forHTTPHeaderField: "User-Agent")
        let session = URLSession(configuration: .ephemeral)
        defer { session.invalidateAndCancel() }
        let (bytes,response) = try await session.bytes(for: request, delegate: self)
        guard (response as? HTTPURLResponse)?.statusCode == 200 else { throw Route.Failure.invalid }
        var data = Data()
        for try await byte in bytes {
            guard data.count < 5_000_000 else { throw Route.Failure.invalid }
            data.append(byte)
        }
        return try Self.install(data)
    }
    static func install(_ data: Data) throws -> [String] {
        guard data.count <= 5_000_000 else { throw Route.Failure.invalid }
        let folder = try Route.directory()
        let candidate = folder.appendingPathComponent("candidate.yaml")
        defer { try? FileManager.default.removeItem(at: candidate) }
        try data.write(to: candidate, options: .atomic)
        let names = try Route.names(candidate)
        try data.write(to: folder.appendingPathComponent("profile.yaml"), options: .atomic)
        return names
    }
}

@MainActor final class Model: ObservableObject {
    @Published var nodes: [String] = []
    @Published var selected = 0
    @Published var backup = -1
    @Published var address = ""
    @Published var rules = UserDefaults.standard.string(forKey:"rules") ?? ""
    @Published var message = ""
    @Published var busy = false
    @Published var automatic = false
    @Published var status = NEVPNStatus.invalid
    private var manager = NETunnelProviderManager()
    var active: Bool { status != .invalid && status != .disconnected }
    func sync() { status = manager.connection.status }
    func load() async {
        do {
            let file = try Route.directory().appendingPathComponent("profile.yaml")
            if FileManager.default.fileExists(atPath: file.path) {
                nodes = try Route.names(file)
                backup = (UserDefaults.standard.object(forKey:"backup") as? Int) ?? -1
                if !nodes.indices.contains(backup) { backup = -1 }
                selected = min(UserDefaults.standard.integer(forKey:"selected"), nodes.count-1)
            }
        } catch { message = "无法读取订阅，请检查共享目录或重新导入。" }
        do {
            let all = try await NETunnelProviderManager.loadAllFromPreferences()
            if let mine = all.first(where: { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Route.tunnelID }) {
                manager = mine
            }
            sync()
        } catch { message = "无法读取系统 VPN 配置，请检查权限。" }
    }
    func recommend() async {
        guard !busy && !active else { return }
        busy = true
        message = "正在测速，最多约 30 秒…"
        defer { busy = false }
        do {
            let sample = try await Task.detached {
                try Route.probe(Route.directory().appendingPathComponent("profile.yaml"))
            }.value
            guard nodes.indices.contains(sample.index) else {
                message = "没有节点连续成功三次，已保留原选择。"
                return
            }
            selected = sample.index
            if backup == selected { backup = -1 }
            UserDefaults.standard.set(selected, forKey:"selected")
            UserDefaults.standard.set(backup, forKey:"backup")
            message = "已选中 "+nodes[selected]+" · 3/3 成功 · 中位数 "+String(sample.median)+" ms"
        } catch { message = "测速失败，已保留原选择。" }
    }
    func update(file: URL? = nil) async {
        guard !busy && !active else { return }
        busy = true
        defer { busy = false }
        do {
            if let file {
                guard file.startAccessingSecurityScopedResource() else { throw Route.Failure.invalid }
                defer { file.stopAccessingSecurityScopedResource() }
                let handle = try FileHandle(forReadingFrom: file)
                defer { try? handle.close() }
                nodes = try Download.install(handle.read(upToCount: 5_000_001) ?? Data())
            } else {
                nodes = try await Download().fetch(address.trimmingCharacters(in: .whitespacesAndNewlines))
            }
            backup = -1
            UserDefaults.standard.removeObject(forKey:"backup")
            address = ""
            selected = 0
            UserDefaults.standard.set(0, forKey:"selected")
            message = "已导入 \(nodes.count) 个独立节点。"
            if automatic {
                busy = false
                await recommend()
            }
        } catch { message = "请检查 HTTPS 地址、网络和 Clash 格式。" }
    }
    func toggle() async {
        guard !busy else { return }
        if active { manager.connection.stopVPNTunnel(); return }
        busy = true
        defer { busy = false }
        do {
            guard selected != backup else { message = "请选择不同的备用节点。"; return }
            UserDefaults.standard.set(backup, forKey:"backup")
            let folder = try Route.directory()
            try Data(rules.utf8).write(to: folder.appendingPathComponent("rules.txt"), options: .atomic)
            UserDefaults.standard.set(rules, forKey:"rules")
            UserDefaults.standard.set(selected, forKey:"selected")
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = Route.tunnelID
            proto.serverAddress = "ViaSwitch Pro"
            proto.providerConfiguration = ["node": selected, "backup": backup, "generation": try Route.generation()]
            manager.protocolConfiguration = proto
            manager.localizedDescription = "ViaSwitch Pro"
            manager.isEnabled = true
            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
            try manager.connection.startVPNTunnel()
            message = ""
            sync()
        } catch { message = "启动失败，请检查节点、规则和 VPN 权限。" }
    }
}

@main struct ViaSwitch: App {
    @State private var choosing = false
    @StateObject private var model = Model()
    var body: some Scene {
        WindowGroup {
            NavigationStack {
                Form {
                    if !model.message.isEmpty { Text(model.message) }
                    if !model.nodes.isEmpty || model.active {
                    Section {
                        Text(model.status == .connected ? "已连接" : model.active ? "切换中…" : "未连接")
                        Picker("节点", selection: $model.selected) {
                            ForEach(model.nodes.indices, id: \.self) { i in Text(model.nodes[i]).tag(i) }
                        }.disabled(model.active)
                        Button(model.active ? "断开" : "连接 VPN") { Task { await model.toggle() } }
                            .disabled(model.nodes.isEmpty && !model.active)
                    }
                    } else {
                        Text("欢迎使用 · 先导入订阅")
                    }
                    if !model.nodes.isEmpty {
                        Section("线路选择") {
                            Button("测速并选用") { Task { await model.recommend() } }
                            Text("前 4 个候选各测 3 次 Google 204，失败即跳过。").font(.footnote)
                            Picker("备用节点", selection: $model.backup) {
                                Text("关闭").tag(-1)
                                ForEach(model.nodes.indices, id: \.self) { i in Text(model.nodes[i]).tag(i) }
                            }
                            if model.backup >= 0 { Text("每 5 分钟按需检测 Google 204，主节点不可用时切换新连接。").font(.footnote) }
                        }.disabled(model.active)
                    }
                    Section("导入 Clash 订阅") {
                        SecureField("HTTPS 订阅地址", text: $model.address)
                        Toggle("导入后测速选线 · 前 4 个各测 3 次 Google 204", isOn: $model.automatic)
                        Button("检查并导入") { Task { await model.update() } }
                        Button("从本机导入 YAML") { choosing = true }
                        DisclosureGroup("还没有订阅？") {
                            Text("第三方服务，链接含邀请码，费用由服务商收取。").font(.footnote)
                            Link("魔戒机场", destination: URL(string:"https://74.82.196.10:8000/register?aff=XmBuRh8J")!)
                            Link("LinkCube", destination: URL(string:"https://linkcube.org/aff.php?aff=7305")!)
                            Link("赔钱机场", destination: URL(string:"https://xn--mes358aby2apfg.com/register?code=gUuh5Pq1&cover=sfw")!)
                            Link("Kitty NetWork", destination: URL(string:"https://kitty.fo/register?invite=NXGF9ZJR")!)
                            Link("NanoCloud", destination: URL(string:"https://cloud.360buyimg.men/auth/register?code=OmWt31WP")!)
                        }
                        Text("仅导入独立节点，忽略订阅的规则和系统设置。").font(.footnote)
                    }.disabled(model.active)
                    Section("分流规则（可选）") {
                        TextEditor(text: $model.rules).frame(minHeight: 90)
                        Text("每行一条，例如 DIRECT 192.168.0.0/16 或 REJECT ads.example.test UDP 8000-9000。单独指定主备可写 PROXY google.com | JP01 | JP02，使用实际节点名。其余连接走所选节点。").font(.footnote)
                    }.disabled(model.active)
                }.disabled(model.busy).navigationTitle("ViaSwitch Pro")
            }.fileImporter(isPresented: $choosing, allowedContentTypes: [.data]) { result in
                if case let .success(url) = result { Task { await model.update(file: url) } }
            }.task { await model.load() }
             .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) { _ in model.sync() }
        }
    }
}
