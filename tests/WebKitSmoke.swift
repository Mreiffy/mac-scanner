import AppKit
import WebKit

// Runs only in the test build. Exercise the actual app bundle, local file origin,
// JavaScript bridge, native error response and bundled illustration on macOS.
func verifyScannerWindow() {
    let deadline = Date().addingTimeInterval(30)
    var testing = false
    Timer.scheduledTimer(withTimeInterval: 0.25, repeats: true) { timer in
        if Date() > deadline {
            fputs("The native interface did not complete its bridge check.\n", stderr)
            exit(1)
        }
        guard !testing, let web = NSApp.windows.compactMap({ $0.contentView as? WKWebView }).first else { return }
        testing = true
        let check = """
        (() => {
          if (typeof window.receiveScanner !== 'function' || !document.querySelector('.folder').naturalWidth) return false;
          if (document.getElementById('alert').textContent === 'This report is no longer available.') return true;
          document.querySelector('[data-scope="home"]').click();
          if (document.querySelector('[data-scope="home"]').getAttribute('aria-pressed') !== 'true') return false;
          window.webkit.messageHandlers.scanner.postMessage({action:'report',id:'missing'});
          return false;
        })()
        """
        web.evaluateJavaScript(check) { result, _ in
            testing = false
            if result as? Bool == true {
                timer.invalidate()
                print("Native WebKit loaded the artwork and completed a round trip through the app bridge.")
                exit(0)
            }
        }
    }
}
