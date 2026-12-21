import AppKit
import Network
import CoreImage
import UniformTypeIdentifiers
import Darwin
import Security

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


// MARK: - Local TLS (self-signed CA + server cert for the current LAN IP)
//
// Why a local CA instead of one self-signed server cert:
// iOS rejects self-signed HTTPS by default. With a stable local CA the user
// installs/trusts the CA once on the iPhone (export button in the UI ->
// AirDrop -> install profile -> Settings > General > About >
// Certificate Trust Settings). The server cert is re-issued automatically
// whenever the Mac's LAN IP changes, so the SAN always matches the URL,
// while the trusted CA stays the same.

enum LocalTLS {
    static let p12Password = "ipa-link-local" // protects identity.p12 at rest only; file is 0600

    static var directory: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        return base.appendingPathComponent("IPA Link/tls", isDirectory: true)
    }
    static var caPEM: URL { directory.appendingPathComponent("ca.pem") }
    static var caDER: URL { directory.appendingPathComponent("ipa-link-ca.cer") }

    private static func run(_ args: [String]) throws {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        proc.arguments = args
        proc.standardOutput = FileHandle.nullDevice
        let err = Pipe(); proc.standardError = err
        try proc.run(); proc.waitUntilExit()
        if proc.terminationStatus != 0 {
            let msg = String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            throw NSError(domain: "IPALinkTLS", code: Int(proc.terminationStatus),
                          userInfo: [NSLocalizedDescriptionKey: "openssl \(args.first ?? "") 失败：\(msg.prefix(300))"])
        }
    }

    /// Returns a SecIdentity for `host` (LAN IP), creating/re-issuing certs as needed.
    static func identity(forHost host: String) throws -> SecIdentity {
        let fm = FileManager.default
        let dir = directory
        try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
        let caKey = dir.appendingPathComponent("ca-key.pem")
        let key = dir.appendingPathComponent("key.pem")
        let csr = dir.appendingPathComponent("csr.pem")
        let cert = dir.appendingPathComponent("cert.pem")
        let p12 = dir.appendingPathComponent("identity.p12")
        let hostFile = dir.appendingPathComponent("host.txt")
        let extFile = dir.appendingPathComponent("server-ext.cnf")
        let caExtFile = dir.appendingPathComponent("ca-ext.cnf")

        if !fm.fileExists(atPath: caPEM.path) || !fm.fileExists(atPath: caKey.path) {
            try """
            [req]
            distinguished_name = dn
            x509_extensions = v3_ca
            prompt = no
            [dn]
            CN = IPA Link Local CA
            [v3_ca]
            basicConstraints=critical,CA:TRUE
            keyUsage=critical,keyCertSign,cRLSign
            subjectKeyIdentifier=hash
            """.write(to: caExtFile, atomically: true, encoding: .utf8)
            try run(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                     "-keyout", caKey.path, "-out", caPEM.path,
                     "-days", "3650", "-config", caExtFile.path])
            try run(["x509", "-in", caPEM.path, "-outform", "der", "-out", caDER.path])
            try? fm.removeItem(at: hostFile) // force server cert re-issue under the new CA
        }

        let issuedFor = (try? String(contentsOf: hostFile, encoding: .utf8))?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if issuedFor != host || !fm.fileExists(atPath: p12.path) {
            try """
            [v3_req]
            basicConstraints=critical,CA:FALSE
            keyUsage=critical,digitalSignature
            extendedKeyUsage=serverAuth
            subjectAltName=IP:\(host),IP:127.0.0.1,DNS:localhost,DNS:ipa-link.local
            """.write(to: extFile, atomically: true, encoding: .utf8)
            try run(["req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                     "-keyout", key.path, "-out", csr.path,
                     "-subj", "/CN=ipa-link.local"])
            try run(["x509", "-req", "-in", csr.path,
                     "-CA", caPEM.path, "-CAkey", caKey.path, "-CAcreateserial",
                     "-out", cert.path, "-days", "825",
                     "-extensions", "v3_req", "-extfile", extFile.path])
            try run(["pkcs12", "-export", "-out", p12.path,
                     "-inkey", key.path, "-in", cert.path, "-certfile", caPEM.path,
                     "-passout", "pass:\(p12Password)"])
            try host.write(to: hostFile, atomically: true, encoding: .utf8)
            for f in [caKey, key, p12] {
                try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: f.path)
            }
        }

        let data = try Data(contentsOf: p12)
        var items: CFArray?
        let opts = [kSecImportExportPassphrase as String: p12Password] as CFDictionary
        let status = SecPKCS12Import(data as CFData, opts, &items)
        guard status == errSecSuccess,
              let arr = items as? [[String: Any]],
              let identity = arr.first?[kSecImportItemIdentity as String] else {
            throw NSError(domain: "IPALinkTLS", code: Int(status),
                          userInfo: [NSLocalizedDescriptionKey: "导入 TLS 证书失败（\(status)）"])
        }
        return identity as! SecIdentity
    }

    static func parameters(forHost host: String) throws -> NWParameters {
        let identity = try identity(forHost: host)
        guard let secIdentity = sec_identity_create(identity) else {
            throw NSError(domain: "IPALinkTLS", code: -1,
                          userInfo: [NSLocalizedDescriptionKey: "创建 TLS identity 失败"])
        }
        let tls = NWProtocolTLS.Options()
        sec_protocol_options_set_local_identity(tls.securityProtocolOptions, secIdentity)
        sec_protocol_options_set_min_tls_protocol_version(tls.securityProtocolOptions, .TLSv12)
        let params = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        params.allowLocalEndpointReuse = true
        return params
    }
}

// MARK: - Minimal HTTPS file server (Network.framework)

final class FileServer {
    private var listener: NWListener?
    private var fileURL: URL?
    private(set) var port: UInt16 = 0
    private let queue = DispatchQueue(label: "ipa-link.server")
    private(set) var activeDownloads = 0

    /// true = HTTPS (local CA), false = plain HTTP fallback if TLS setup failed
    private(set) var isTLS = false
    private(set) var tlsError: String?
    var onStateChange: (() -> Void)?

    func start(file: URL, preferredPort: UInt16 = 8765) throws {
        stop()
        fileURL = file
        let ports = [preferredPort, preferredPort &+ 1, preferredPort &+ 2, preferredPort &+ 3, preferredPort &+ 4]
        var lastError: Error = NWError.posix(.EADDRINUSE)
        for p in ports {
            do {
                let host = lanIPv4() ?? "127.0.0.1"
                let params: NWParameters
                do {
                    params = try LocalTLS.parameters(forHost: host)
                    isTLS = true; tlsError = nil
                } catch {
                    // Never leave the user with no service: fall back to HTTP and say so in the UI.
                    let tcp = NWParameters.tcp
                    tcp.allowLocalEndpointReuse = true
                    params = tcp
                    isTLS = false; tlsError = error.localizedDescription
                }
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
            if error != nil { conn.cancel(); return }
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
            self.stream(file: fileURL, to: conn) { _ in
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

// MARK: - Palette (follows system appearance)

enum Palette {
    static let accent = NSColor(srgbRed: 0xF0 / 255, green: 0x88 / 255, blue: 0x2A / 255, alpha: 1)
    static let accentPressed = NSColor(srgbRed: 0xD9 / 255, green: 0x76 / 255, blue: 0x20 / 255, alpha: 1)

    static func dyn(_ light: NSColor, _ dark: NSColor) -> NSColor {
        NSColor(name: nil) { ap in
            ap.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua ? dark : light
        }
    }
    static let bg = dyn(NSColor(srgbRed: 0.961, green: 0.961, blue: 0.969, alpha: 1),
                        NSColor(srgbRed: 0.110, green: 0.106, blue: 0.133, alpha: 1))
    static let card = dyn(NSColor.white,
                          NSColor(srgbRed: 0.169, green: 0.165, blue: 0.200, alpha: 1))
    static let cardBorder = dyn(NSColor.black.withAlphaComponent(0.06),
                                NSColor.white.withAlphaComponent(0.08))
    static let secondaryButton = dyn(NSColor(srgbRed: 0.918, green: 0.918, blue: 0.933, alpha: 1),
                                     NSColor(srgbRed: 0.235, green: 0.231, blue: 0.275, alpha: 1))
    static let secondaryButtonPressed = dyn(NSColor(srgbRed: 0.863, green: 0.863, blue: 0.882, alpha: 1),
                                            NSColor(srgbRed: 0.286, green: 0.282, blue: 0.333, alpha: 1))
    static let green = NSColor(srgbRed: 0.204, green: 0.780, blue: 0.349, alpha: 1)
}

// MARK: - Cards & buttons (self-drawn)

class CardView: NSView {
    var highlighted = false { didSet { needsDisplay = true } }
    override func draw(_ dirtyRect: NSRect) {
        let r = bounds.insetBy(dx: 0.5, dy: 0.5)
        let path = NSBezierPath(roundedRect: r, xRadius: 14, yRadius: 14)
        (highlighted ? Palette.accent.withAlphaComponent(0.10) : Palette.card).setFill()
        path.fill()
        (highlighted ? Palette.accent.withAlphaComponent(0.9) : Palette.cardBorder).setStroke()
        path.lineWidth = highlighted ? 1.5 : 1
        path.stroke()
    }
}

final class PillButton: NSButton {
    enum Kind { case primary, secondary }
    var kind: Kind = .secondary { didSet { needsDisplay = true } }
    private var pressed = false { didSet { needsDisplay = true } }

    override var isEnabled: Bool { didSet { needsDisplay = true } }

    override func draw(_ dirtyRect: NSRect) {
        let h = bounds.height
        let path = NSBezierPath(roundedRect: bounds.insetBy(dx: 0.5, dy: 0.5), xRadius: min(h / 2, 10), yRadius: min(h / 2, 10))
        var bg: NSColor
        var fg: NSColor
        switch kind {
        case .primary:
            bg = pressed ? Palette.accentPressed : Palette.accent
            fg = .white
        case .secondary:
            bg = pressed ? Palette.secondaryButtonPressed : Palette.secondaryButton
            fg = NSColor.labelColor
        }
        if !isEnabled { bg = bg.withAlphaComponent(0.4) }
        bg.setFill()
        path.fill()
        let attrs: [NSAttributedString.Key: Any] = [
            .font: NSFont.systemFont(ofSize: 13, weight: .semibold),
            .foregroundColor: isEnabled ? fg : fg.withAlphaComponent(0.5)
        ]
        let str = NSAttributedString(string: title, attributes: attrs)
        let size = str.size()
        str.draw(at: NSPoint(x: (bounds.width - size.width) / 2, y: (bounds.height - size.height) / 2))
    }

    override func mouseDown(with event: NSEvent) {
        guard isEnabled else { return }
        pressed = true
        var upInside = false
        while true {
            guard let e = window?.nextEvent(matching: [.leftMouseUp, .leftMouseDragged]) else { break }
            let p = convert(e.locationInWindow, from: nil)
            if e.type == .leftMouseDragged {
                pressed = bounds.contains(p)
            } else {
                pressed = false
                upInside = bounds.contains(p)
                break
            }
        }
        if upInside, let action {
            NSApp.sendAction(action, to: target, from: self)
        }
    }
}

final class DotView: NSView {
    var color: NSColor = Palette.green { didSet { needsDisplay = true } }
    override func draw(_ dirtyRect: NSRect) {
        color.setFill()
        NSBezierPath(ovalIn: bounds.insetBy(dx: 1, dy: 1)).fill()
    }
}

final class BadgeIconView: NSView {
    override func draw(_ dirtyRect: NSRect) {
        Palette.accent.setFill()
        NSBezierPath(roundedRect: bounds, xRadius: 12, yRadius: 12).fill()

        let white = NSColor.white
        white.setStroke()

        let phone = NSBezierPath(roundedRect: NSRect(x: 14, y: 9, width: 20, height: 30), xRadius: 5, yRadius: 5)
        phone.lineWidth = 2
        phone.stroke()

        let shaft = NSBezierPath()
        shaft.lineWidth = 2.2
        shaft.lineCapStyle = .round
        shaft.move(to: NSPoint(x: 24, y: 31))
        shaft.line(to: NSPoint(x: 24, y: 21))
        shaft.stroke()

        let head = NSBezierPath()
        head.lineWidth = 2.2
        head.lineCapStyle = .round
        head.lineJoinStyle = .round
        head.move(to: NSPoint(x: 20, y: 25))
        head.line(to: NSPoint(x: 24, y: 21))
        head.line(to: NSPoint(x: 28, y: 25))
        head.stroke()
    }
}

final class QRBackgroundView: NSView {
    var image: NSImage? { didSet { needsDisplay = true } }
    override func draw(_ dirtyRect: NSRect) {
        let path = NSBezierPath(roundedRect: bounds, xRadius: 10, yRadius: 10)
        NSColor.white.setFill()
        path.fill()
        Palette.cardBorder.setStroke()
        path.lineWidth = 1
        path.stroke()
        if let image {
            let inset: CGFloat = 8
            image.draw(in: bounds.insetBy(dx: inset, dy: inset))
        } else if let icon = NSImage(systemSymbolName: "qrcode", accessibilityDescription: nil) {
            let cfg = NSImage.SymbolConfiguration(pointSize: 44, weight: .light)
                .applying(.init(paletteColors: [NSColor.tertiaryLabelColor]))
            if let tinted = icon.withSymbolConfiguration(cfg) {
                let s = tinted.size
                tinted.draw(in: NSRect(x: (bounds.width - s.width) / 2,
                                       y: (bounds.height - s.height) / 2,
                                       width: s.width, height: s.height))
            }
        }
    }
}

// MARK: - Root view (window background + whole-window drop)

final class RootView: NSView {
    var onFile: ((URL) -> Void)?
    private var dragHighlight = false { didSet { dropCard?.highlighted = dragHighlight } }
    weak var dropCard: CardView?

    override func draw(_ dirtyRect: NSRect) {
        Palette.bg.setFill()
        bounds.fill()
    }

    private func ipaURL(from info: NSDraggingInfo) -> URL? {
        guard let urls = info.draggingPasteboard.readObjects(forClasses: [NSURL.self], options: [.urlReadingFileURLsOnly: true]) as? [URL] else { return nil }
        return urls.first { $0.pathExtension.lowercased() == "ipa" }
    }

    override func draggingEntered(_ sender: NSDraggingInfo) -> NSDragOperation {
        if ipaURL(from: sender) != nil { dragHighlight = true; return .copy }
        return []
    }
    override func draggingExited(_ sender: NSDraggingInfo?) { dragHighlight = false }
    override func draggingEnded(_ sender: NSDraggingInfo) { dragHighlight = false }
    override func performDragOperation(_ sender: NSDraggingInfo) -> Bool {
        dragHighlight = false
        if let url = ipaURL(from: sender) { onFile?(url); return true }
        return false
    }
}

// MARK: - App

final class AppDelegate: NSObject, NSApplicationDelegate {
    private var window: NSWindow!
    private var root: RootView!
    private var dropCard: CardView!
    private var fileTitle: NSTextField!
    private var fileSub: NSTextField!
    private var urlField: NSTextField!
    private var linkStatusDot: DotView!
    private var linkStatus: NSTextField!
    private var qrBox: QRBackgroundView!
    private var startButton: PillButton!
    private var copyButton: PillButton!
    private let server = FileServer()
    private var currentFile: URL?

    func applicationDidFinishLaunching(_ notification: Notification) {
        buildUI()
        server.onStateChange = { [weak self] in self?.refresh() }
        for arg in CommandLine.arguments.dropFirst() {
            let u = URL(fileURLWithPath: arg)
            if u.pathExtension.lowercased() == "ipa", FileManager.default.fileExists(atPath: u.path) {
                load(url: u)
                break
            }
        }
        refresh()
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        if let u = urls.first(where: { $0.pathExtension.lowercased() == "ipa" }) { load(url: u) }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    private func label(_ text: String, size: CGFloat, weight: NSFont.Weight = .regular, color: NSColor = .labelColor) -> NSTextField {
        let l = NSTextField(labelWithString: text)
        l.font = .systemFont(ofSize: size, weight: weight)
        l.textColor = color
        return l
    }

    private func buildUI() {
        let W: CGFloat = 660, H: CGFloat = 486
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: W, height: H),
                          styleMask: [.titled, .closable, .miniaturizable, .fullSizeContentView],
                          backing: .buffered, defer: false)
        window.title = "IPA 安装链接"
        window.titleVisibility = .hidden
        window.titlebarAppearsTransparent = true
        window.isMovableByWindowBackground = true
        window.center()

        // 支持 -AppleInterfaceStyle Dark|Light 强制外观（用于截图/测试）
        if let idx = CommandLine.arguments.firstIndex(of: "-AppleInterfaceStyle"), idx + 1 < CommandLine.arguments.count {
            let v = CommandLine.arguments[idx + 1].lowercased()
            window.appearance = NSAppearance(named: v == "dark" ? .darkAqua : .aqua)
        }

        root = RootView(frame: NSRect(x: 0, y: 0, width: W, height: H))
        root.registerForDraggedTypes([.fileURL])
        window.contentView = root
        root.onFile = { [weak self] url in self?.load(url: url) }

        let title = label("IPA 安装链接", size: 26, weight: .bold)
        title.frame = NSRect(x: 28, y: 402, width: 400, height: 34)
        root.addSubview(title)

        let subtitle = label("把 .ipa 变成一条局域网安装链接，手机扫码或粘贴即可安装", size: 13, color: .secondaryLabelColor)
        subtitle.frame = NSRect(x: 28, y: 378, width: 540, height: 18)
        root.addSubview(subtitle)

        // drop card
        dropCard = CardView(frame: NSRect(x: 28, y: 232, width: 604, height: 126))
        root.dropCard = dropCard
        root.addSubview(dropCard)

        let badge = BadgeIconView(frame: NSRect(x: 24, y: 39, width: 48, height: 48))
        dropCard.addSubview(badge)

        fileTitle = label("把 .ipa 拖到这里", size: 15, weight: .semibold)
        fileTitle.frame = NSRect(x: 88, y: 62, width: 300, height: 20)
        dropCard.addSubview(fileTitle)

        fileSub = label("也可以选择文件；服务只对外提供这一个 IPA", size: 12, color: .secondaryLabelColor)
        fileSub.frame = NSRect(x: 88, y: 42, width: 320, height: 17)
        dropCard.addSubview(fileSub)

        let chooseButton = PillButton(title: "选择文件", target: self, action: #selector(chooseIPA))
        chooseButton.kind = .secondary
        chooseButton.bezelStyle = .regularSquare
        chooseButton.isBordered = false
        chooseButton.frame = NSRect(x: 372, y: 47, width: 100, height: 32)
        dropCard.addSubview(chooseButton)

        startButton = PillButton(title: "启动服务", target: self, action: #selector(toggleServer))
        startButton.kind = .primary
        startButton.bezelStyle = .regularSquare
        startButton.isBordered = false
        startButton.frame = NSRect(x: 480, y: 47, width: 100, height: 32)
        dropCard.addSubview(startButton)

        // link card
        let linkCard = CardView(frame: NSRect(x: 28, y: 60, width: 604, height: 156))
        root.addSubview(linkCard)

        let linkTitle = label("安装链接", size: 12, weight: .semibold, color: .secondaryLabelColor)
        linkTitle.frame = NSRect(x: 24, y: 122, width: 100, height: 16)
        linkCard.addSubview(linkTitle)

        urlField = NSTextField(labelWithString: "—")
        urlField.font = .monospacedSystemFont(ofSize: 16, weight: .semibold)
        urlField.lineBreakMode = .byTruncatingMiddle
        urlField.frame = NSRect(x: 24, y: 92, width: 400, height: 24)
        linkCard.addSubview(urlField)

        linkStatusDot = DotView(frame: NSRect(x: 24, y: 66, width: 8, height: 8))
        linkStatusDot.color = .tertiaryLabelColor
        linkCard.addSubview(linkStatusDot)

        linkStatus = label("服务未启动", size: 12, color: .secondaryLabelColor)
        linkStatus.frame = NSRect(x: 38, y: 60, width: 300, height: 17)
        linkCard.addSubview(linkStatus)

        qrBox = QRBackgroundView(frame: NSRect(x: 452, y: 18, width: 128, height: 128))
        linkCard.addSubview(qrBox)

        copyButton = PillButton(title: "复制链接", target: self, action: #selector(copyURL))
        copyButton.kind = .primary
        copyButton.bezelStyle = .regularSquare
        copyButton.isBordered = false
        copyButton.frame = NSRect(x: 24, y: 16, width: 100, height: 32)
        linkCard.addSubview(copyButton)

        let hint = NSTextField(wrappingLabelWithString: "同一 Wi-Fi · 首次用 HTTPS：点「导出信任证书」隔空投送到 iPhone 安装并在设置里开启完全信任 · 关闭窗口即停止")
        hint.font = .systemFont(ofSize: 11)
        hint.textColor = .tertiaryLabelColor
        hint.frame = NSRect(x: 28, y: 26, width: 604, height: 16)
        root.addSubview(hint)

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
        let attrs = (try? FileManager.default.attributesOfItem(atPath: url.path)) ?? [:]
        let sizeMB = ((attrs[.size] as? NSNumber)?.uint64Value).map { Double($0) / 1_048_576 } ?? 0
        fileTitle.stringValue = url.lastPathComponent
        fileTitle.lineBreakMode = .byTruncatingMiddle
        fileSub.stringValue = String(format: "%.0f MB · 拖入新的 IPA 可直接替换", sizeMB)
        do {
            try server.start(file: url)
        } catch {
            linkStatus.stringValue = "启动失败：\(error.localizedDescription)"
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
            linkStatus.stringValue = "启动失败：\(error.localizedDescription)"
        }
        refresh()
    }

    @objc private func exportCA() {

        // Ensure the CA exists even before the first server start.
        _ = try? LocalTLS.identity(forHost: lanIPv4() ?? "127.0.0.1")
        guard FileManager.default.fileExists(atPath: LocalTLS.caDER.path) else {
            NSSound.beep(); return
        }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "ipa-link-ca.cer"
        panel.allowedContentTypes = [UTType(filenameExtension: "cer")].compactMap { $0 }
        if panel.runModal() == .OK, let dest = panel.url {
            try? FileManager.default.removeItem(at: dest)
            try? FileManager.default.copyItem(at: LocalTLS.caDER, to: dest)
        }

    }

    @objc private func copyURL() {
        guard server.isRunning else { NSSound.beep(); return }
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(urlField.stringValue, forType: .string)
    }

    private func refresh() {
        if server.isRunning, currentFile != nil {
            let host = lanIPv4() ?? "127.0.0.1"
            urlField.stringValue = "\(server.isTLS ? "https" : "http")://\(host):\(server.port)/app.ipa"
            urlField.textColor = .labelColor
            linkStatusDot.color = Palette.green
            linkStatus.stringValue = server.activeDownloads > 0
                ? "正在下载（\(server.activeDownloads) 个连接）"
                : (server.isTLS
                    ? "HTTPS 运行中 · 端口 \(server.port) · 手机需先信任本地 CA 证书"
                    : "HTTP 回退运行中（TLS 失败：\(server.tlsError ?? "未知")）")
            startButton.title = "停止服务"
            startButton.kind = .secondary
            copyButton.isEnabled = true
            qrBox.image = qrImage(urlField.stringValue)
        } else {
            urlField.stringValue = "https://192.168.x.x:8765/app.ipa"
            urlField.textColor = .tertiaryLabelColor
            linkStatusDot.color = .tertiaryLabelColor
            linkStatus.stringValue = currentFile == nil ? "选择 IPA 后会自动启动服务" : "服务已停止"
            startButton.title = "启动服务"
            startButton.kind = .primary
            copyButton.isEnabled = false
            qrBox.image = nil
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
        print("SELFTEST_URL=\(server.isTLS ? "https" : "http")://127.0.0.1:\(server.port)/app.ipa")
        print("SELFTEST_CA=\(LocalTLS.caDER.path)")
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
