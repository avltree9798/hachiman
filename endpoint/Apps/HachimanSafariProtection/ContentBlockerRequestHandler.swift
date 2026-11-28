import Foundation
import UniformTypeIdentifiers

/// Safari web protection: serves block rules that the app generated from the
/// verified indicator pack. It falls back to the rules bundled with the app.
final class ContentBlockerRequestHandler: NSObject, NSExtensionRequestHandling {
    func beginRequest(with context: NSExtensionContext) {
        let url = SharedIndicators.blockerURL.flatMap { FileManager.default.fileExists(atPath: $0.path) ? $0 : nil }
            ?? Bundle.main.url(forResource: "safari-rules", withExtension: "json")
        let item = NSExtensionItem()
        if let url, let attachment = NSItemProvider(contentsOf: url) {
            item.attachments = [attachment]
        }
        context.completeRequest(returningItems: [item], completionHandler: nil)
    }
}
