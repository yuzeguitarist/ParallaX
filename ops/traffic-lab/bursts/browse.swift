// Loads pages in WebKit (Safari's engine and network stack) through a SOCKS5 proxy.
// usage: browse PORT DWELL_SECONDS URL...
import AppKit
import Network
import WebKit

final class Browser: NSObject, WKNavigationDelegate {
    let port: UInt16, dwell: Double
    var urls: [String], view: WKWebView!, token = 0, start = Date()
    init(port: UInt16, dwell: Double, urls: [String]) { self.port = port; self.dwell = dwell; self.urls = urls }
    func next() {
        token += 1
        guard !urls.isEmpty else { print("done"); fflush(stdout); exit(0) }
        let url = urls.removeFirst(), mine = token
        let store = WKWebsiteDataStore.nonPersistent()
        store.proxyConfigurations = [ProxyConfiguration(socksv5Proxy: .hostPort(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port)!))]
        let c = WKWebViewConfiguration(); c.websiteDataStore = store
        view = WKWebView(frame: NSRect(x: 0, y: 0, width: 1280, height: 900), configuration: c)
        view.customUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.2 Safari/605.1.15"
        view.navigationDelegate = self
        view.load(URLRequest(url: URL(string: url)!))
        start = Date(); print("load \(url)"); fflush(stdout)
        for (i, y) in [600, 1500, 3000, 6000].enumerated() {
            DispatchQueue.main.asyncAfter(deadline: .now() + dwell * Double(i + 1) / 5) { if mine == self.token { self.view.evaluateJavaScript("window.scrollTo(0,\(y))") } }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + dwell) { if mine == self.token { self.next() } }
    }
    func say(_ what: String) { print(String(format: "  %@ %.2f", what, -start.timeIntervalSinceNow)); fflush(stdout) }
    func webView(_ w: WKWebView, didCommit n: WKNavigation!) { say("answered") }
    func webView(_ w: WKWebView, didFinish n: WKNavigation!) { say("finished") }
    func webView(_ w: WKWebView, didFail n: WKNavigation!, withError e: Error) { print("  failed \(e.localizedDescription)"); fflush(stdout) }
    func webView(_ w: WKWebView, didFailProvisionalNavigation n: WKNavigation!, withError e: Error) { print("  failed \(e.localizedDescription)"); fflush(stdout) }
}
let a = CommandLine.arguments
let app = NSApplication.shared; app.setActivationPolicy(.prohibited)
let b = Browser(port: UInt16(a[1])!, dwell: Double(a[2])!, urls: Array(a[3...]))
DispatchQueue.main.async { b.next() }
app.run()
