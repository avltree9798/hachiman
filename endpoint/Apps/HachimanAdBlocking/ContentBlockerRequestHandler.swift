import Foundation

/// Hachiman Ad Blocking: a separate Safari content blocker, so it can be turned on
/// and off independently of web protection, and a list problem here can never
/// affect malicious-site blocking. Serves the list the app downloaded from the
/// console and already verified and compiled; until there is one, blocks nothing.
final class ContentBlockerRequestHandler: NSObject, NSExtensionRequestHandling {
    static let appGroup = "group.uk.co.avltree9798.hachiman"
    // Safari rejects an empty list; this rule can never match a real URL.
    static let nothing = Data(#"[{"action":{"type":"block"},"trigger":{"url-filter":"^hachiman-noop:"}}]"#.utf8)

    func beginRequest(with context: NSExtensionContext) {
        let item = NSExtensionItem()
        let downloaded = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: Self.appGroup)?
            .appending(path: "adblock-rules.json")
        if let url = downloaded, FileManager.default.fileExists(atPath: url.path), let attachment = NSItemProvider(contentsOf: url) {
            item.attachments = [attachment]
        } else {
            // Same delivery path Safari expects (a JSON file), written to the extension's own temp directory.
            let url = FileManager.default.temporaryDirectory.appending(path: "adblock-none.json")
            if (try? Self.nothing.write(to: url, options: .atomic)) != nil, let attachment = NSItemProvider(contentsOf: url) {
                item.attachments = [attachment]
            }
        }
        context.completeRequest(returningItems: [item], completionHandler: nil)
    }
}
