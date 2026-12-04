import AppKit
import Network
import CoreImage
import UniformTypeIdentifiers
import Darwin

// MARK: - LAN IP

func lanIPv4() -> String? {
    var ifaddrPtr: UnsafeMutablePointer<ifaddrs>? = nil
    guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else { return nil }
    defer { freeifaddrs(ifaddrPtr) }
    var candidates: [String: String] = [:]
    for ptr in sequence(first: first, next: { $0.pointee.ifa_next }) {
        let ifa = ptr.pointee
        guard let addr = ifa.ifa_addr, addr.pointee.sa_family == UInt8(AF_INET) else { continue }
        let name = String(cString: ifa.ifa_name)
        guard name != "lo0" else { continue }
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let len = socklen_t(addr.pointee.sa_len)
        if getnameinfo(addr, len, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
            let ip = String(cString: host)
            if !ip.hasPrefix("169.254.") { candidates[name] = ip }
        }
    }
    return candidates["en0"] ?? candidates["en1"] ?? candidates.values.first
}

// MARK: - Minimal HTTP file server (Network.framework)

final class FileServer {
    private var listener: NWListener?
    private var fileURL: URL?
    private(set) var port: UInt16 = 0
    private let queue = DispatchQueue(label: "ipa-link.server")
    private(set) var activeDownloads = 0
    var onStateChange: (() -> Void)?

    func start(file: URL, preferredPort: UInt16 = 8765) throws {
        stop()
        fileURL = file
        let ports = [preferredPort, preferredPort &+ 1, preferredPort &+ 2, preferredPort &+ 3, preferredPort &+ 4]
        var lastError: Error = NWError.posix(.EADDRINUSE)
        for p in ports {
            do {
                let params = NWParameters.tcp
                params.allowLocalEndpointReuse = true
                let l = try NWListener(using: params, on: NWEndpoint.Port(rawValue: p)!)
                var bound = false
                var bindError: Error? = nil
                let sem = DispatchSemaphore(value: 0)
                l.stateUpdateHandler = { state in
                    switch state {
                    case .ready: bound = true; sem.signal()
                    case .failed(let e): bindError = e; sem.signal()
                    default: break
                    }
                }
                l.newConnectionHandler = { [weak self] conn in self?.handle(conn) }
                l.start(queue: queue)
                _ = sem.wait(timeout: .now() + 2)
                if bound {
                    listener = l
                    port = p
                    DispatchQueue.main.async { self.onStateChange?() }
                    return
                }
                l.cancel()
                if let e = bindError { lastError = e }
            } catch {
                lastError = error
            }
        }
        throw lastError
    }

    func stop() {
        listener?.cancel()
        listener = nil
        DispatchQueue.main.async { self.onStateChange?() }
    }

    var isRunning: Bool { listener != nil }

    private func handle(_ conn: NWConnection) {
        conn.start(queue: queue)
        receiveHeaders(conn, accumulated: Data())
    }

    private func receiveHeaders(_ conn: NWConnection, accumulated: Data) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 16384) { [weak self] data, _, isComplete, error in
            guard let self else { conn.cancel(); return }
            if let error = error {
                conn.cancel()
                _ = error
                return
            }
            var buf = accumulated
            if let data { buf.append(data) }
            if buf.range(of: Data("\r\n\r\n".utf8)) == nil && !isComplete && buf.count < 65536 {
                self.receiveHeaders(conn, accumulated: buf)
                return
            }
            self.respond(conn, request: buf)
        }
    }

    private func respond(_ conn: NWConnection, request: Data) {
        let head = String(decoding: request.prefix(4096), as: UTF8.self)
        let firstLine = head.split(separator: "\r\n").first.map(String.init) ?? ""
        let parts = firstLine.split(separator: " ")
        let method = parts.count > 0 ? String(parts[0]) : ""
        guard let fileURL, method == "GET" || method == "HEAD" else {
            let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            conn.send(content: Data(resp.utf8), completion: .contentProcessed { _ in conn.cancel() })
            return
        }
        let attrs = (try? FileManager.default.attributesOfItem(atPath: fileURL.path)) ?? [:]
        let size = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
        let respHead = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: \(size)\r\nAccept-Ranges: none\r\nConnection: close\r\n\r\n"
        conn.send(content: Data(respHead.utf8), completion: .contentProcessed { [weak self] err in
            guard let self, err == nil else { conn.cancel(); return }
            if method == "HEAD" { conn.cancel(); return }
            self.activeDownloads += 1
            DispatchQueue.main.async { self.onStateChange?() }
            self.stream(file: fileURL, to: conn) { ok in
                _ = ok
                conn.cancel()
                DispatchQueue.main.async {
                    self.activeDownloads = max(0, self.activeDownloads - 1)
                    self.onStateChange?()
                }
            }
        })
    }

    private func stream(file: URL, to conn: NWConnection, done: @escaping (Bool) -> Void) {
        guard let fh = try? FileHandle(forReadingFrom: file) else { done(false); return }
        func nextChunk() {
            let data = (try? fh.read(upToCount: 1 << 20)) ?? nil
            guard let data, !data.isEmpty else {
                try? fh.close()
                done(true)
                return
            }
            conn.send(content: data, completion: .contentProcessed { err in
                if err != nil { try? fh.close(); done(false) } else { nextChunk() }
            })
        }
        nextChunk()
    }
}

// MARK: - Drag & drop view

final class DropView: NSView {
    var onFile: ((URL) -> Void)?
    private var highlighted = false { didSet { needsDisplay = true } }

    override init(frame: NSRect) {
        super.init(frame: frame)
        registerForDraggedTypes([.fileURL])
        wantsLayer = true
    }
    required init?(coder: NSCoder) { fatalError() }

    private func ipaURL(from info: NSDraggingInfo) -> URL? {
        guard let urls = info.draggingPasteboard.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) as? [URL] else { return nil }
        return urls.first { $0.pathExtension.lowercased() == "ipa" }
    }

    override func draggingEntered(_ sender: NSDraggingInfo) -> NSDragOperation {
        if ipaURL(from: sender) != nil { highlighted = true; return .copy }
        return []
    }
    override func draggingExited(_ sender: NSDraggingInfo?) { highlighted = false }
    override func draggingEnded(_ sender: NSDraggingInfo) { highlighted = false }

    override func performDragOperation(_ sender: NSDraggingInfo) -> Bool {
        highlighted = false
        if let url = ipaURL(from: sender) { onFile?(url); return true }
        return false
    }

    override func draw(_ dirtyRect: NSRect) {
        NSColor.controlBackgroundColor.setFill()
        bounds.fill()
        let path = NSBezierPath(roundedRect: bounds.insetBy(dx: 6, dy: 6), xRadius: 10, yRadius: 10)
        (highlighted ? NSColor.controlAccentColor : NSColor.separatorColor).setStroke()
        path.lineWidth = 2
        path.setLineDash([6, 4], count: 2, phase: 0)
        path.stroke()
    }
}

// MARK: - App

final class AppDelegate: NSObject, NSApplicationDelegate {
    private var window: NSWindow!
    private var dropView: DropView!
    private var fileLabel: NSTextField!
    private var urlField: NSTextField!
    private var qrView: NSImageView!
    private var statusLabel: NSTextField!
    private var startButton: NSButton!
    private var copyButton: NSButton!
    private let server = FileServer()
    private var currentFile: URL?

    func applicationDidFinishLaunching(_ notification: Notification) {
        buildUI()
        server.onStateChange = { [weak self] in self?.refresh() }
        refresh()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    private func buildUI() {
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 560, height: 400),
                          styleMask: [.titled, .closable, .miniaturizable],
                          backing: .buffered, defer: false)
        window.title = "IPA 安装链接"
        window.center()

        let content = NSView(frame: NSRect(x: 0, y: 0, width: 560, height: 400))
        window.contentView = content

        dropView = DropView(frame: NSRect(x: 16, y: 220, width: 320, height: 160))
        dropView.onFile = { [weak self] url in self?.load(url: url) }
        content.addSubview(dropView)

        let dropHint = NSTextField(labelWithString: "把 .ipa 拖到这里\n或点下方「选择 IPA…」")
        dropHint.alignment = .center
        dropHint.font = .systemFont(ofSize: 14)
        dropHint.textColor = .secondaryLabelColor
        dropHint.frame = NSRect(x: 26, y: 270, width: 300, height: 60)
        content.addSubview(dropHint)

        fileLabel = NSTextField(labelWithString: "未选择文件")
        fileLabel.font = .systemFont(ofSize: 12)
        fileLabel.textColor = .secondaryLabelColor
        fileLabel.lineBreakMode = .byTruncatingMiddle
        fileLabel.frame = NSRect(x: 16, y: 192, width: 528, height: 18)
        content.addSubview(fileLabel)

        qrView = NSImageView(frame: NSRect(x: 392, y: 220, width: 152, height: 152))
        qrView.imageScaling = .scaleProportionallyUpOrDown
        content.addSubview(qrView)

        let urlTitle = NSTextField(labelWithString: "安装链接（手机与 Mac 需在同一 Wi-Fi）：")
        urlTitle.font = .systemFont(ofSize: 12, weight: .medium)
        urlTitle.frame = NSRect(x: 16, y: 150, width: 528, height: 18)
        content.addSubview(urlTitle)

        urlField = NSTextField(labelWithString: "—")
        urlField.font = .monospacedSystemFont(ofSize: 15, weight: .semibold)
        urlField.lineBreakMode = .byTruncatingMiddle
        urlField.frame = NSRect(x: 16, y: 120, width: 528, height: 22)
        content.addSubview(urlField)

        statusLabel = NSTextField(labelWithString: "服务未启动")
        statusLabel.font = .systemFont(ofSize: 12)
        statusLabel.textColor = .secondaryLabelColor
        statusLabel.frame = NSRect(x: 16, y: 92, width: 528, height: 18)
        content.addSubview(statusLabel)

        let chooseButton = NSButton(title: "选择 IPA…", target: self, action: #selector(chooseIPA))
        chooseButton.bezelStyle = .rounded
        chooseButton.frame = NSRect(x: 16, y: 48, width: 110, height: 32)
        content.addSubview(chooseButton)

        startButton = NSButton(title: "启动服务", target: self, action: #selector(toggleServer))
        startButton.bezelStyle = .rounded
        startButton.keyEquivalent = "\r"
        startButton.frame = NSRect(x: 134, y: 48, width: 110, height: 32)
        content.addSubview(startButton)

        copyButton = NSButton(title: "复制链接", target: self, action: #selector(copyURL))
        copyButton.bezelStyle = .rounded
        copyButton.frame = NSRect(x: 252, y: 48, width: 110, height: 32)
        content.addSubview(copyButton)

        let hint = NSTextField(wrappingLabelWithString: "在手机上打开 LiveContainer（或其他安装器）→ 右上角 ＋ → Install from URL → 粘贴链接。首次安装如弹出防火墙提示，请点「允许」。用完直接关掉窗口即可。")
        hint.font = .systemFont(ofSize: 11)
        hint.textColor = .tertiaryLabelColor
        hint.frame = NSRect(x: 16, y: 10, width: 528, height: 30)
        content.addSubview(hint)

        window.makeKeyAndOrderFront(nil)
    }

    @objc private func chooseIPA() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [UTType(filenameExtension: "ipa")].compactMap { $0 }
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        if panel.runModal() == .OK, let url = panel.url { load(url: url) }
    }

    private func load(url: URL) {
        currentFile = url
        server.stop()
        let sizeMB = ((try? FileManager.default.attributesOfItem(atPath: url.path)[.size]) as? NSNumber).map { Double($0.uint64Value) / 1_048_576 } ?? 0
        fileLabel.stringValue = String(format: "%@  (%.0f MB)", url.lastPathComponent, sizeMB)
        do {
            try server.start(file: url)
        } catch {
            statusLabel.stringValue = "启动失败：\(error.localizedDescription)"
        }
        refresh()
    }

    @objc private func toggleServer() {
        if server.isRunning {
            server.stop()
            refresh()
            return
        }
        guard let file = currentFile else {
            NSSound.beep()
            return
        }
        do { try server.start(file: file) } catch {
            statusLabel.stringValue = "启动失败：\(error.localizedDescription)"
        }
        refresh()
    }

    @objc private func copyURL() {
        guard server.isRunning else { NSSound.beep(); return }
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(urlField.stringValue, forType: .string)
    }

    private func refresh() {
        if server.isRunning, let file = currentFile {
            let host = lanIPv4() ?? "127.0.0.1"
            let url = "http://\(host):\(server.port)/app.ipa"
            urlField.stringValue = url
            statusLabel.stringValue = "服务已启动 · 端口 \(server.port)" + (server.activeDownloads > 0 ? " · 正在下载 \(server.activeDownloads)" : "")
            startButton.title = "停止服务"
            copyButton.isEnabled = true
            qrView.image = qrImage(url)
            _ = file
        } else {
            urlField.stringValue = "—"
            statusLabel.stringValue = currentFile == nil ? "服务未启动" : "服务已停止"
            startButton.title = "启动服务"
            copyButton.isEnabled = false
            qrView.image = nil
        }
    }

    private func qrImage(_ string: String) -> NSImage? {
        guard let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(Data(string.utf8), forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 10, y: 10))
        let rep = NSCIImageRep(ciImage: scaled)
        let img = NSImage(size: rep.size)
        img.addRepresentation(rep)
        return img
    }
}

// MARK: - Entry (with --selftest for headless verification)

let args = CommandLine.arguments
if let idx = args.firstIndex(of: "--selftest"), idx + 1 < args.count {
    let file = URL(fileURLWithPath: args[idx + 1])
    let seconds = args.count > idx + 2 ? (Double(args[idx + 2]) ?? 10) : 10
    let server = FileServer()
    do {
        try server.start(file: file)
        print("SELFTEST_URL=http://127.0.0.1:\(server.port)/app.ipa")
        fflush(stdout)
        RunLoop.current.run(until: Date().addingTimeInterval(seconds))
        server.stop()
        exit(0)
    } catch {
        print("SELFTEST_FAILED \(error)")
        exit(1)
    }
} else {
    let app = NSApplication.shared
    let delegate = AppDelegate()
    app.delegate = delegate
    app.setActivationPolicy(.regular)
    app.activate(ignoringOtherApps: true)
    app.run()
}
