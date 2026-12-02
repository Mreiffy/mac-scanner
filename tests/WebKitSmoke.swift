import AppKit
import WebKit

// Runs only in the test build. Exercise the actual app bundle, local file origin,
// JavaScript bridge, native error response and bundled illustration on macOS.
func verifyScannerWindow() {
    let deadline = Date().addingTimeInterval(30)
    var testing = false
    var cancelledUninstall = false
    Timer.scheduledTimer(withTimeInterval: 0.25, repeats: true) { timer in
        if Date() > deadline {
            fputs("The native interface did not complete its bridge check.\n", stderr)
            exit(1)
        }
        guard !testing, let web = NSApp.windows.compactMap({ $0.contentView as? WKWebView }).first else { return }
        if let sheet = web.window?.attachedSheet {
            func cancelButton(_ root: NSView) -> NSButton? {
                if let b = root as? NSButton, b.title == "Cancel" { return b }
                for child in root.subviews { if let b = cancelButton(child) { return b } }
                return nil
            }
            if let view = sheet.contentView, let cancel = cancelButton(view) {
                cancel.performClick(nil)
                cancelledUninstall = true
            }
            return
        }
        testing = true
        let check = """
        (() => {
          if (typeof window.receiveScanner !== 'function' || !document.querySelector('.folder').naturalWidth) return false;
          if (window.checkedBridge) {
            if (document.getElementById('care').hidden || document.getElementById('care-content').getAttribute('aria-busy') === 'true') return false;
            if (!window.checkedCare) {
              window.checkedCare = true;
              Array.from(document.querySelectorAll('#care-nav button')).find(b => b.textContent === 'Performance').click();
              return false;
            }
            if (!window.requestedUninstall) {
              if (!document.querySelector('#care-content').textContent.includes('Highest CPU use')) return false;
              document.querySelector('#care-nav button').click();
              document.querySelector('.uninstall-self').click();
              window.requestedUninstall = true;
              return false;
            }
            return document.querySelector('.uninstall-self')?.disabled === false;
          }
          if (document.getElementById('alert').textContent === 'This report is no longer available.') {
            window.checkedBridge = true;
            document.getElementById('show-care').click();
            return false;
          }
          document.querySelector('[data-scope="home"]').click();
          if (document.querySelector('[data-scope="home"]').getAttribute('aria-pressed') !== 'true') return false;
          window.webkit.messageHandlers.scanner.postMessage({action:'report',id:'missing'});
          return false;
        })()
        """
        web.evaluateJavaScript(check) { result, _ in
            testing = false
            if result as? Bool == true && cancelledUninstall && FileManager.default.fileExists(atPath:Bundle.main.bundlePath) {
                timer.invalidate()
                print("Native WebKit loaded the artwork, completed the scanner bridge round trip displayed live Mac performance, and cancelled the native uninstall confirmation with the app intact.")
                exit(0)
            }
        }
    }
}
