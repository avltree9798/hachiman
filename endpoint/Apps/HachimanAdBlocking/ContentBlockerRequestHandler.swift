import Foundation

/// Hachiman Ad Blocking: a separate Safari content blocker, so it can be turned on
/// and off independently of web protection, and a list problem here can never
/// affect malicious-site blocking. Serves the bundled, WebKit-validated list.
final class ContentBlockerRequestHandler: NSObject, NSExtensionRequestHandling {
    func beginRequest(with context: NSExtensionContext) {
        let item = NSExtensionItem()
        if let url = Bundle.main.url(forResource: "adblock-rules", withExtension: "json"), let attachment = NSItemProvider(contentsOf: url) {
            item.attachments = [attachment]
        }
        context.completeRequest(returningItems: [item], completionHandler: nil)
    }
}
