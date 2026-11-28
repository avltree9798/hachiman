import HachimanMobileThreat
import IdentityLookup

/// SMS link protection. iOS calls this only for messages from unknown senders.
/// Links are checked on the device against the verified indicator pack. No
/// network deferral is used, and message content is never stored or sent anywhere.
final class MessageFilterExtension: ILMessageFilterExtension, ILMessageFilterQueryHandling {
    private lazy var scanner: MessageLinkScanner? = SharedIndicators.loadPack().map { MessageLinkScanner(pack: $0, setID: SharedIndicators.setID) }

    func handle(_ queryRequest: ILMessageFilterQueryRequest, context: ILMessageFilterExtensionContext,
                completion: @escaping (ILMessageFilterQueryResponse) -> Void) {
        let response = ILMessageFilterQueryResponse()
        if let body = queryRequest.messageBody, let scanner, scanner.classify(body).verdict == .junk {
            response.action = .junk
        } else {
            response.action = .none
        }
        completion(response)
    }
}
