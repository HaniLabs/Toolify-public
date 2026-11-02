import AppKit
import os
let fixtureLog = OSLog(subsystem: "org.workflow.NativeAppleEventFixture", category: "catalog")

final class CatalogApp: NSObject, NSApplicationDelegate {
    var window: NSWindow!
    let query = NSTextField(string: "")
    let result = NSTextField(wrappingLabelWithString: "{}")
    func applicationDidFinishLaunching(_ notification: Notification) {
        // Initialize Cocoa scripting before installing our direct handler. Lazy
        // suite initialization after an unknown event would otherwise replace it.
        _ = NSScriptSuiteRegistry.shared()
        NSAppleEventManager.shared().setEventHandler(self, andSelector: #selector(receiveLookup(_:withReplyEvent:)), forEventClass: 0x57464c57, andEventID: 0x6c6f6f6b)
        window = NSWindow(contentRect: NSRect(x: 100, y: 100, width: 600, height: 300), styleMask: [.titled, .closable, .miniaturizable], backing: .buffered, defer: false)
        window.title = "Workflow Native Catalog"
        window.isReleasedWhenClosed = false
        query.frame = NSRect(x: 25, y: 220, width: 400, height: 28)
        query.setAccessibilityLabel("Search products")
        let button = NSButton(title: "Lookup", target: self, action: #selector(lookup))
        button.frame = NSRect(x: 440, y: 218, width: 125, height: 32)
        button.setAccessibilityLabel("Lookup")
        result.frame = NSRect(x: 25, y: 35, width: 540, height: 160)
        result.isEditable = false
        result.isSelectable = true
        result.lineBreakMode = .byWordWrapping
        result.maximumNumberOfLines = 0
        result.cell?.wraps = true
        result.cell?.isScrollable = false
        result.cell?.usesSingleLineMode = false
        result.setAccessibilityLabel("Result")
        window.contentView!.addSubview(query)
        window.contentView!.addSubview(button)
        window.contentView!.addSubview(result)
        window.orderFrontRegardless()
    }
    func lookupJSON(_ q: String) -> String {
        let catalog: [[String: Any]] = [["name":"blue notebook", "stock":7], ["name":"red notebook", "stock":3], ["name":"blue pen", "stock":12]]
        let items = catalog.filter { ($0["name"] as! String).localizedCaseInsensitiveContains(q) || q.isEmpty }
        let total = items.reduce(0) { $0 + ($1["stock"] as! Int) }
        let value: [String:Any] = ["query":q, "items":items, "total_stock":total]
        return String(data:try! JSONSerialization.data(withJSONObject:value, options:[.sortedKeys]), encoding:.utf8)!
    }
    @objc func lookup() {
        let q = query.stringValue
        result.stringValue = lookupJSON(q)
        os_log("catalog API candidate AppleEvent WFLW/look direct UTF8 query=%{public}@ reply JSON", log: fixtureLog, type: .default, q)
    }
    @objc func receiveLookup(_ event: NSAppleEventDescriptor, withReplyEvent reply: NSAppleEventDescriptor) {
        guard let q = event.paramDescriptor(forKeyword: 0x2d2d2d2d)?.stringValue, q.utf8.count <= 4096 else {
            reply.setParam(NSAppleEventDescriptor(int32: -1700), forKeyword: 0x6572726e)
            return
        }
        // Read-only business operation: no UI, files, preferences or catalog state are changed.
        os_log("AppleEvent WFLW/look received query=%{public}@", log: fixtureLog, type: .default, q)
        // Controlled fault injection occurs after permission preflight and receipt.
        if q == "__workflow_slow_lookup__" { Thread.sleep(forTimeInterval: 7) }
        reply.setParam(NSAppleEventDescriptor(string: lookupJSON(q)), forKeyword: 0x2d2d2d2d)
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}
let app = NSApplication.shared
let delegate = CatalogApp()
app.setActivationPolicy(.regular)
app.delegate = delegate
app.run()
