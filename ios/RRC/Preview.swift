#if DEBUG
import UIKit

/// Simulator check of the build workflow (never in the release app): RRC_PREVIEW=stream opens the remote screen without
/// a computer and shows the paw's picker, so a launch crash or a broken layout is seen before anybody installs the app.
enum Preview {
    private static var done = false

    static func run(from list: UIViewController) {
        guard !done, let mode = ProcessInfo.processInfo.environment["RRC_PREVIEW"] else { return }
        done = true
        let root = String(repeating: "ab", count: 32), key = Hex.of(App.shared.publicKey)
        // The bridge to core/trust: a code is produced, and an uncertified device is never trusted.
        precondition(RRCCore.approvalCode(subject: key, root: root).count == 17)
        precondition(!RRCCore.isTrusted(root: root, cache: "c 00\n", subject: key, role: 1))
        precondition(RRCCore.mergeTrust(root: root, cache: "c 00\nv 11\n").isEmpty)
        precondition(RRCCore.ownerHash("x").count == 64 && !RRCCore.localAddresses().isEmpty)
        guard mode == "stream" else { return }
        let app = App.shared
        app.state = RRCState.connected.rawValue
        app.rrcConfigWidth(1920, height: 1080, display: 1, displayCount: 4)
        let stream = StreamViewController()
        stream.modalPresentationStyle = .fullScreen
        list.present(stream, animated: false) { DispatchQueue.main.asyncAfter(deadline: .now() + 1) { stream.openPicker() } }
    }
}
#endif
