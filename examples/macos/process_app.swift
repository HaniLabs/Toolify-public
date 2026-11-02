import AppKit
import Darwin

// Controlled helper: actual catalog computation crosses a private pipe.
// The process collector observes identity/parentage, never this payload.
if CommandLine.arguments.dropFirst().first == "--catalog-worker" {
    while let line = readLine() {
        guard let data = line.data(using: .utf8),
              let q = try? JSONDecoder().decode(String.self, from: data) else { exit(2) }
        let catalog: [[String: Any]] = [["name":"blue notebook", "stock":7], ["name":"red notebook", "stock":3], ["name":"blue pen", "stock":12]]
        let items = catalog.filter { ($0["name"] as! String).localizedCaseInsensitiveContains(q) || q.isEmpty }
        let value: [String:Any] = ["query":q, "items":items, "total_stock":items.reduce(0) { $0 + ($1["stock"] as! Int) }]
        let reply = try! JSONSerialization.data(withJSONObject:value, options:[.sortedKeys])
        FileHandle.standardOutput.write(reply + Data([10]))
    }
    exit(0)
}

final class CatalogApp: NSObject, NSApplicationDelegate {
    var window: NSWindow!
    let query = NSTextField(string: "")
    let result = NSTextField(wrappingLabelWithString: "{}")
    var worker: Process?
    var input: Pipe?
    var output: Pipe?
    func applicationDidFinishLaunching(_ notification: Notification) {
        window = NSWindow(contentRect: NSRect(x: 100, y: 100, width: 600, height: 300), styleMask: [.titled, .closable, .miniaturizable], backing: .buffered, defer: false)
        window.title = "Workflow Native Catalog"
        window.isReleasedWhenClosed = false
        query.frame = NSRect(x: 25, y: 220, width: 400, height: 28)
        query.setAccessibilityLabel("Search products")
        let button = NSButton(title: "Lookup", target: self, action: #selector(lookup))
        button.frame = NSRect(x: 440, y: 218, width: 125, height: 32)
        button.setAccessibilityLabel("Lookup")
        let stop = NSButton(title: "Stop helper", target: self, action: #selector(stopWorker))
        stop.frame = NSRect(x: 440, y: 182, width: 125, height: 32)
        stop.setAccessibilityLabel("Stop helper")
        result.frame = NSRect(x: 25, y: 25, width: 540, height: 150)
        result.isEditable = false
        result.isSelectable = true
        result.lineBreakMode = .byWordWrapping
        result.maximumNumberOfLines = 0
        result.cell?.wraps = true
        result.cell?.isScrollable = false
        result.cell?.usesSingleLineMode = false
        result.setAccessibilityLabel("Result")
        for view in [query,button,stop,result] as [NSView] { window.contentView!.addSubview(view) }
        window.orderFrontRegardless()
    }
    @objc func stopWorker() {
        input?.fileHandleForWriting.closeFile()
        worker?.waitUntilExit()
        output?.fileHandleForReading.closeFile()
        worker = nil; input = nil; output = nil
    }
    @objc func lookup() {
        do {
            if worker == nil {
                let p = Process(); let i = Pipe(); let o = Pipe()
                p.executableURL = Bundle.main.executableURL
                p.arguments = ["--catalog-worker"]
                p.standardInput = i; p.standardOutput = o
                try p.run()
                worker = p; input = i; output = o
            }
            let request = try JSONEncoder().encode(query.stringValue)
            input!.fileHandleForWriting.write(request + Data([10]))
            let reply = output!.fileHandleForReading.availableData
            guard !reply.isEmpty, let text = String(data: reply, encoding: .utf8) else { result.stringValue="helper failed";return }
            result.stringValue = text.trimmingCharacters(in: .newlines)
        } catch { result.stringValue = "helper failed" }
    }
    func applicationWillTerminate(_ notification: Notification) { stopWorker() }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}
let app = NSApplication.shared
let delegate = CatalogApp()
app.setActivationPolicy(.regular)
app.delegate = delegate
app.run()
