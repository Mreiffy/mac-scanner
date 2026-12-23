import Foundation
import UserNotifications

/// Notifications can appear on the lock screen. Only fixed messages and routes
/// leave the app. A click reopens the current results, never a file action.
enum ProtectionNotice: String, CaseIterable {
    case detection, incomplete, scheduled, downloads, ai, startup

    var destination: String {
        switch self {
        case .detection, .incomplete, .scheduled: return "history"
        case .downloads: return "downloads"
        case .ai: return "skills"
        case .startup: return "startup"
        }
    }

    var message: String {
        switch self {
        case .detection: return "Keep the flagged file closed. Open Scan history to review it."
        case .incomplete: return "A scan couldn’t check everything. Open Scan history to see why."
        case .scheduled: return "Your daily scan needs attention. Open Scan history to review the result."
        case .downloads: return "Some downloads couldn’t be checked. Open Mac Scanner to see the next step."
        case .ai: return "Review a change or an incomplete check in AI security."
        case .startup: return "Review the latest check in Startup & add-ons."
        }
    }

    static func scan(_ report: [String:Any]) -> ProtectionNotice? {
        if (report["detections"] as? Int ?? 0) > 0 { return .detection }
        if report["state"] as? String == "cancelled" { return nil }
        // Transient automatic failures have their own bounded retry schedule.
        if report["automatic"] as? Bool == true && report["definition_failure"] != nil { return nil }
        if report["state"] as? String == "failed" || (report["skipped"] as? Int ?? 0) > 0 ||
            report["saved"] as? Bool == false { return .incomplete }
        return nil
    }
}

final class ProtectionAlerts: NSObject, UNUserNotificationCenterDelegate {
    private static let key = "sendProtectionAlerts"
    private static let prefix = "mac-scanner."
    private var generation = 0
    private(set) var available = false
    var open: ((String) -> Void)?
    var status: (([String:Any]) -> Void)?

    static var requested: Bool { UserDefaults.standard.bool(forKey: key) }

    func start() {
        #if !SCANNER_UI_TEST
        UNUserNotificationCenter.current().delegate = self
        #endif
    }

    func refresh() {
        generation += 1
        let request = generation
        guard Self.requested else { publish(false); return }
        #if SCANNER_UI_TEST
        publish(false)
        #else
        UNUserNotificationCenter.current().getNotificationSettings { [weak self] settings in
            let permitted = settings.authorizationStatus == .authorized && settings.alertSetting == .enabled
            DispatchQueue.main.async {
                guard let self = self, request == self.generation else { return }
                self.publish(permitted)
            }
        }
        #endif
    }

    private func publish(_ permitted: Bool) {
        available = Self.requested && permitted
        status?(["event":"alertStatus", "requested":Self.requested, "enabled":available])
    }

    func setEnabled(_ enabled: Bool) {
        generation += 1
        UserDefaults.standard.set(enabled, forKey:Self.key)
        #if SCANNER_UI_TEST
        publish(false)
        #else
        let center = UNUserNotificationCenter.current()
        if enabled {
            center.requestAuthorization(options:[.alert]) { [weak self] _, _ in
                DispatchQueue.main.async { self?.refresh() }
            }
        } else {
            let ids = ProtectionNotice.allCases.map { Self.prefix + $0.rawValue }
            center.removePendingNotificationRequests(withIdentifiers:ids)
            center.removeDeliveredNotifications(withIdentifiers:ids)
            publish(false)
        }
        #endif
    }

    /// The scheduled agent can run without an open window. Never prompt for
    /// permission from the agent and allow it to exit promptly after delivery.
    static func post(_ notice: ProtectionNotice, wait: Bool = false, failure: (() -> Void)? = nil) {
        guard requested else { failure?(); return }
        #if !SCANNER_UI_TEST
        let content = UNMutableNotificationContent()
        content.title = "Mac Scanner needs your attention"
        content.body = notice.message
        let alert = UNNotificationRequest(identifier:prefix + notice.rawValue, content:content, trigger:nil)
        let done = DispatchSemaphore(value:0)
        UNUserNotificationCenter.current().add(alert) { error in
            if error != nil, let failure = failure { DispatchQueue.main.async { failure() } }
            done.signal()
        }
        if wait { _ = done.wait(timeout:.now() + 3) }
        #endif
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
                                withCompletionHandler completionHandler: @escaping () -> Void) {
        let id = response.notification.request.identifier
        if response.actionIdentifier == UNNotificationDefaultActionIdentifier,
           let notice = ProtectionNotice.allCases.first(where: { Self.prefix + $0.rawValue == id }) {
            DispatchQueue.main.async { [weak self] in self?.open?(notice.destination) }
        }
        completionHandler()
    }
}
