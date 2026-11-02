import AppKit
#if WORKFLOW_LOGS
import os
let fixtureLog = OSLog(subsystem: "org.workflow.NativeLogFixture", category: "catalog")
#endif

final class CatalogApp: NSObject, NSApplicationDelegate {
    var window: NSWindow!
    let query = NSTextField(string: "")
    let result = NSTextField(wrappingLabelWithString: "{}")
    func applicationDidFinishLaunching(_ notification: Notification) {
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
    @objc func lookup() {
        let catalog: [[String: Any]] = [["name":"blue notebook", "stock":7], ["name":"red notebook", "stock":3], ["name":"blue pen", "stock":12]]
        let q = query.stringValue
        #if WORKFLOW_LOGS
        let signpost = OSSignpostID(log: fixtureLog)
        os_signpost(.begin, log: fixtureLog, name: "Lookup", signpostID: signpost, "query=%{public}@", q)
        os_log("lookup request query=%{public}@", log: fixtureLog, type: .default, q)
        #endif
        let items = catalog.filter { ($0["name"] as! String).localizedCaseInsensitiveContains(q) || q.isEmpty }
        let total = items.reduce(0) { $0 + ($1["stock"] as! Int) }
        let value: [String:Any] = ["query":q, "items":items, "total_stock":total]
        let data = try! JSONSerialization.data(withJSONObject:value, options:[.sortedKeys])
        result.stringValue = String(data:data, encoding:.utf8)!
        #if WORKFLOW_LOGS
        os_log("lookup result query=%{public}@ total=%{public}d", log: fixtureLog, type: .default, q, total)
        os_signpost(.end, log: fixtureLog, name: "Lookup", signpostID: signpost, "total=%{public}d", total)
        #endif
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}
let app = NSApplication.shared
let delegate = CatalogApp()
app.setActivationPolicy(.regular)
app.delegate = delegate
app.run()
