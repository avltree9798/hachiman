import HachimanDomain
import HachimanThreatIntel
import UIKit
import UniformTypeIdentifiers

/// Share-sheet URL check. It runs entirely in the extension, holds no
/// credentials, and handles one explicit user-shared item at a time.
final class ShareViewController: UIViewController {
    private let label = UILabel()

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground
        label.numberOfLines = 0
        label.textAlignment = .center
        label.font = .preferredFont(forTextStyle: .headline)
        label.adjustsFontForContentSizeCategory = true
        label.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(label)
        NSLayoutConstraint.activate([
            label.centerXAnchor.constraint(equalTo: view.centerXAnchor), label.centerYAnchor.constraint(equalTo: view.centerYAnchor),
            label.leadingAnchor.constraint(equalTo: view.layoutMarginsGuide.leadingAnchor),
            label.trailingAnchor.constraint(equalTo: view.layoutMarginsGuide.trailingAnchor),
        ])
        label.text = "Checking…"
        Task { await check() }
    }

    private func check() async {
        guard let item = (extensionContext?.inputItems as? [NSExtensionItem])?.first,
            let provider = item.attachments?.first(where: { $0.hasItemConformingToTypeIdentifier(UTType.url.identifier) }),
            let url = try? await provider.loadItem(forTypeIdentifier: UTType.url.identifier) as? URL
        else { return finish("Nothing to check") }
        guard let packURL = Bundle.main.url(forResource: "bundled-iocs", withExtension: "json"), let data = try? Data(contentsOf: packURL),
            let pack = try? IOCPack.load(data, nowMicros: UTCTimestamp.micros(Date()))
        else { return finish("Unknown: no indicator data") }
        let r = URLChecker(pack: pack, setID: "malicious-domains").check(url.absoluteString)
        switch r.verdict {
        case .match: finish("⚠️ \(r.hostname ?? "") is listed as malicious")
        case .noMatch: finish("\(r.hostname ?? "") isn't listed. That doesn't mean it's safe.")
        case .unknown: finish("Unknown: no indicator data")
        case .unsupported: finish("This link can't be checked")
        }
    }

    @MainActor private func finish(_ text: String) {
        label.text = text
        Task {
            try? await Task.sleep(for: .seconds(3))
            extensionContext?.completeRequest(returningItems: nil)
        }
    }
}
