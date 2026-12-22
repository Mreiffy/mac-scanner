import AppKit
import WebKit

// This WebKit instance has no native message handlers. Simulate macOS replies
// so CI never changes login items, privacy settings, alerts or real files.
let application = NSApplication.shared
application.setActivationPolicy(.prohibited)
let ui = URL(fileURLWithPath:CommandLine.arguments[1],isDirectory:true)
let scenarios = try String(contentsOfFile:CommandLine.arguments[2],encoding:.utf8)
let config = WKWebViewConfiguration()
config.websiteDataStore = .nonPersistent()
config.userContentController.addUserScript(WKUserScript(source:"""
    window.requests = [];
    window.webkit = {messageHandlers:{scanner:{postMessage:msg=>window.requests.push(msg)}}};
    """, injectionTime:.atDocumentStart, forMainFrameOnly:true))
let web = WKWebView(frame:NSRect(x:0,y:0,width:960,height:616),configuration:config)
final class Check: NSObject, WKNavigationDelegate {
    func webView(_ view: WKWebView, didFinish navigation: WKNavigation!) {
        view.evaluateJavaScript(scenarios) { result, error in
            if let error = error as NSError? { print(error.userInfo); exit(1) }
            guard let checks = result as? Int, checks > 0 else { exit(1) }
            print("Passed",checks,"setup, permission and scanner mode checks in WebKit.")
            exit(0)
        }
    }
}
let check = Check()
web.navigationDelegate = check
web.loadFileURL(ui.appendingPathComponent("index.html"),allowingReadAccessTo:ui)
DispatchQueue.main.asyncAfter(deadline:.now()+30) { print("Setup tests timed out"); exit(1) }
application.run()
