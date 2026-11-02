import AppKit

final class CatalogApp: NSObject, NSApplicationDelegate {
    var window: NSWindow!
    let query = NSTextField(string: "")
    let resultQuery = NSTextField(labelWithString: "No lookup yet")
    let resultCount = NSTextField(labelWithString: "0")
    let resultStock = NSTextField(labelWithString: "0")
    func applicationDidFinishLaunching(_ notification: Notification) {
        window = NSWindow(contentRect: NSRect(x: 100, y: 100, width: 600, height: 300), styleMask: [.titled, .closable, .miniaturizable], backing: .buffered, defer: false)
        window.title = "Workflow Native Catalog"
        window.isReleasedWhenClosed = false
        query.frame = NSRect(x: 25, y: 220, width: 400, height: 28)
        query.setAccessibilityLabel("Search products")
        let button = NSButton(title: "Lookup", target: self, action: #selector(lookup))
        button.frame = NSRect(x: 440, y: 218, width: 125, height: 32)
        button.setAccessibilityLabel("Lookup")
        window.contentView!.addSubview(query)
        window.contentView!.addSubview(button)
        for (index, item) in [("Matched query", resultQuery), ("Matching products", resultCount), ("Total stock", resultStock)].enumerated() {
            let label = NSTextField(labelWithString: item.0 + ":")
            label.frame = NSRect(x: 25, y: 160 - index * 45, width: 170, height: 24)
            item.1.frame = NSRect(x: 205, y: 160 - index * 45, width: 355, height: 24)
            item.1.isSelectable = true
            item.1.setAccessibilityLabel(item.0)
            window.contentView!.addSubview(label)
            window.contentView!.addSubview(item.1)
        }
        window.orderFrontRegardless()
    }
    @objc func lookup() {
        let catalog: [[String: Any]] = [["name":"blue notebook", "stock":7], ["name":"red notebook", "stock":3], ["name":"blue pen", "stock":12]]
        let q = query.stringValue
        let items = catalog.filter { ($0["name"] as! String).localizedCaseInsensitiveContains(q) || q.isEmpty }
        let total = items.reduce(0) { $0 + ($1["stock"] as! Int) }
        resultQuery.stringValue = q
        resultCount.stringValue = String(items.count)
        resultStock.stringValue = String(total)
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}
let app = NSApplication.shared
let delegate = CatalogApp()
app.setActivationPolicy(.regular)
app.delegate = delegate
app.run()
