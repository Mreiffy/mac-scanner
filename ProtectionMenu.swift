import AppKit

/// The native menu stays usable when WebKit is hidden or throttled.
/// No filenames or connection details are shown outside the main window.
final class ProtectionMenu: NSObject, NSMenuDelegate {
    private var item: NSStatusItem?
    private var enabled = Set<String>()
    private var notices = [String:String]()
    private var busy = Set<String>()
    private var pending = 0
    private var historyWarning = false
    private var rulesUnavailable = false
    private var indicatorsUnavailable = false
    private var definitionsUnavailable = false
    var open: ((String) -> Void)?
    var isMonitoring: Bool { !enabled.isEmpty }
    private var attention: Bool {
        historyWarning || definitionsUnavailable || !enabled.isDisjoint(with:notices.keys) || notices["aiDownloads"] != nil ||
            (enabled.contains("aiAudit") && (rulesUnavailable || indicatorsUnavailable))
    }

    func receive(_ event: [String:Any]) {
        let op = event["op"] as? String ?? ""
        let key: String
        switch event["event"] as? String {
        case "definitionHealth":
            let value = event["value"] as? [String:Any]
            definitionsUnavailable = value == nil || value?["failure"] != nil ||
                (value?["success"] != nil && (value?["missing"] as? [String] ?? []).count > 0)
            updateIcon()
            return
        case "downloadStatus":
            key = "downloads"
            pending = ["checking","pending","queued"].reduce(0) { $0 + (event[$1] as? Int ?? 0) }
            if event["state"] as? String == "denied" { notices[key] = "Access needed" }
            else if (event["unchecked"] as? Int ?? 0) > 0 { notices[key] = "Checks incomplete" }
            else if (event["pending"] as? Int ?? 0) > 0 { notices[key] = "Retry pending" }
            else { notices[key] = nil }
            if event["state"] as? String == "starting" { busy.insert(key) } else { busy.remove(key) }
        case "careProtection":
            key = op
        case "history":
            let rows = event["items"] as? [[String:Any]] ?? []
            historyWarning = event["incomplete"] as? Bool == true || rows.contains { row in
                let count = row["detections"] as? Int ?? 0
                guard count > 0 else { return false }
                if row["actionHistoryUnavailable"] as? Bool == true { return true }
                let actions = row["actions"] as? [String:String] ?? [:]
                let resolved = actions.filter { entry in
                    guard let i = Int(entry.key), i >= 0, i < count, String(i) == entry.key else { return false }
                    return ["quarantined","deleted","trashed","uninstalled"].contains(entry.value)
                }
                return resolved.count < count
            }
            updateIcon()
            return
        case "careProgress", "careError", "careData", "careIdle":
            let kind = event["event"] as? String
            if op == "indicatorRefresh", kind != "careProgress" {
                let data = event["value"] as? [String:Any]
                indicatorsUnavailable = data?["status"] as? String != "current"
                updateIcon()
                return
            }
            if op == "ruleRefresh" {
                if kind == "careError" { rulesUnavailable = true }
                if kind == "careData" { rulesUnavailable = false }
                updateIcon()
                return
            }
            guard op == "aiAudit" || op == "startupAudit" || op == "aiDownloads" else { return }
            if event["cleared"] as? Bool == true { notices[op] = nil }
            if kind == "careProgress" { busy.insert(op) } else { busy.remove(op) }
            if kind == "careError" { notices[op] = "Check incomplete" }
            if let result = event["value"] as? [String:Any] {
                if result["limited"] as? Bool == true || result["referenceInvalid"] as? Bool == true ||
                    (result["skipped"] as? Int ?? 0) > (result["supporting"] as? Int ?? 0) { notices[op] = "Check incomplete" }
                else if (result["changes"] as? Int ?? 0) > 0 || (result["removed"] as? Int ?? 0) > 0 {
                    notices[op] = "Changes to review"
                } else { notices[op] = (result["flagged"] as? Int ?? 0) > 0 ? "Review suggested" : nil }
            }
            updateIcon()
            return
        default: return
        }
        if event["enabled"] as? Bool == true { enabled.insert(key) }
        else { enabled.remove(key) }
        updateIcon()
    }

    private func updateIcon() {
        guard isMonitoring else {
            if let item = item { NSStatusBar.system.removeStatusItem(item) }
            item = nil
            return
        }
        if item == nil {
            let status = NSStatusBar.system.statusItem(withLength:NSStatusItem.squareLength)
            let menu = NSMenu()
            menu.delegate = self
            status.menu = menu
            item = status
        }
        let label = attention ? "Mac Scanner · Review needed" : "Mac Scanner · Monitoring"
        let icon = attention ? "exclamationmark.shield" : "shield"
        item?.button?.image = NSImage(systemSymbolName:icon, accessibilityDescription:label)
        item?.button?.toolTip = label
    }

    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        func add(_ title: String, _ route: String) {
            let link = menu.addItem(withTitle:title, action:#selector(show(_:)), keyEquivalent:"")
            link.representedObject = route
            link.target = self
        }
        add("Open Mac Scanner", "open")
        menu.addItem(.separator())
        for (key, label, page) in [("downloads","Downloads","downloads"), ("aiAudit","AI security","skills"),
                                  ("startupAudit","Startup & add-ons","startup")] where enabled.contains(key) {
            var status = busy.contains(key) ? "Checking…" : "Watching"
            if key == "downloads" && pending > 0 { status = String(pending) + " pending" }
            add(label + " · " + (notices[key] ?? status), page)
        }
        if rulesUnavailable && enabled.contains("aiAudit") { add("AI rule update unavailable", "skills") }
        if notices["aiDownloads"] != nil { add("Review AI downloads", "skills") }
        if indicatorsUnavailable && enabled.contains("aiAudit") { add("Check AI package reports", "definitions") }
        if definitionsUnavailable { add("Check threat definitions", "definitions") }
        add(historyWarning ? "Scan history · Review needed" : "Scan history", "history")
        menu.addItem(.separator())
        menu.addItem(withTitle:"Quit Mac Scanner and stop monitoring", action:#selector(NSApplication.terminate(_:)), keyEquivalent:"")
            .target = NSApp
    }

    @objc private func show(_ sender: NSMenuItem) {
        if let page = sender.representedObject as? String { open?(page) }
    }
}
