import AppKit

let size: CGFloat = 1024
let image = NSImage(size: NSSize(width: size, height: size))
image.lockFocus()

// background rounded square with gradient
let rect = NSRect(x: 32, y: 32, width: size - 64, height: size - 64)
let path = NSBezierPath(roundedRect: rect, xRadius: 225, yRadius: 225)
let gradient = NSGradient(colors: [
    NSColor(calibratedRed: 0.98, green: 0.63, blue: 0.29, alpha: 1),
    NSColor(calibratedRed: 0.91, green: 0.46, blue: 0.12, alpha: 1)
])!
gradient.draw(in: path, angle: -60)

// phone outline
let phoneRect = NSRect(x: 362, y: 212, width: 300, height: 600)
let phone = NSBezierPath(roundedRect: phoneRect, xRadius: 56, yRadius: 56)
NSColor.white.withAlphaComponent(0.95).setStroke()
phone.lineWidth = 22
phone.stroke()

// download arrow
if let arrow = NSImage(systemSymbolName: "arrow.down", accessibilityDescription: nil) {
    let config = NSImage.SymbolConfiguration(pointSize: 300, weight: .bold)
    if let scaled = arrow.withSymbolConfiguration(config) {
        let tinted = NSImage(size: scaled.size)
        tinted.lockFocus()
        NSColor.white.set()
        let r = NSRect(origin: .zero, size: scaled.size)
        scaled.draw(in: r)
        r.fill(using: .sourceAtop)
        tinted.unlockFocus()
        let w = scaled.size.width
        let h = scaled.size.height
        tinted.draw(in: NSRect(x: (size - w) / 2, y: (size - h) / 2 - 30, width: w, height: h))
    }
}

// link glyph bottom corner
if let link = NSImage(systemSymbolName: "link", accessibilityDescription: nil) {
    let config = NSImage.SymbolConfiguration(pointSize: 150, weight: .semibold)
    if let scaled = link.withSymbolConfiguration(config) {
        let bgRect = NSRect(x: 640, y: 120, width: 220, height: 220)
        let bg = NSBezierPath(ovalIn: bgRect)
        NSColor.white.setFill()
        bg.fill()
        let tint = NSImage(size: scaled.size)
        tint.lockFocus()
        NSColor(calibratedRed: 0.91, green: 0.46, blue: 0.12, alpha: 1).set()
        let r = NSRect(origin: .zero, size: scaled.size)
        scaled.draw(in: r)
        r.fill(using: .sourceAtop)
        tint.unlockFocus()
        let w = scaled.size.width
        let h = scaled.size.height
        tint.draw(in: NSRect(x: bgRect.midX - w / 2, y: bgRect.midY - h / 2, width: w, height: h))
    }
}

image.unlockFocus()

guard let tiff = image.tiffRepresentation,
      let rep = NSBitmapImageRep(data: tiff),
      let png = rep.representation(using: .png, properties: [:]) else {
    fatalError("png fail")
}
try! png.write(to: URL(fileURLWithPath: CommandLine.arguments[1]))
print("icon written")
