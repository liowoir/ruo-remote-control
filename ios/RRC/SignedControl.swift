import Foundation

/// Signed control on the iPad (core/trust.h; same rules as the PC's win/trustsync.cpp and Android's Trust.java):
///  - the account root is the one packaged into this app, pinned locally and never read from Drive;
///  - certificates are cached locally and only ever added (deleting files in Drive revokes nothing);
///  - a new iPad asks the account's controllers for approval and shows the code to compare.
final class SignedControl {
    static let shared = SignedControl()
    private let d = UserDefaults.standard
    private let controller = 1

    private static func packaged(_ key: String) -> String { Bundle.main.object(forInfoDictionaryKey: key) as? String ?? "" }
    private var root: String { d.string(forKey: "trust_root") ?? "" }
    private var cache: String { d.string(forKey: "trust_cache") ?? "" }

    var pinned: Bool { root.count == 64 }
    /// The code to show while this iPad waits for approval ("" if none).
    var pendingCode: String { d.string(forKey: "pend_code") ?? "" }

    /// This iPad's certificate chain, handed to every computer it connects to.
    func prepareBundle(subject: String) { RRCCore.useBundle(root: root, cache: cache, subject: subject) }

    /// Syncs with the account's Drive and asks for approval while this iPad is not a controller yet. Error text or nil.
    func refresh(subject: String, deviceName: String) async -> String? {
        guard let account = GoogleAuth.shared.signedIn else { return nil }
        let builtIn = Self.packaged("RRCTrustRoot")
        if !pinned && builtIn.count == 64 && RRCCore.ownerHash(account.sub) == Self.packaged("RRCTrustOwner") {
            d.set(builtIn, forKey: "trust_root")
        }
        guard pinned else { return nil }  // signed control is not on for this account / build
        let certs = await GoogleAuth.shared.listNotes(prefix: "cert-")
        if let e = certs.error { return e }
        let revokes = await GoogleAuth.shared.listNotes(prefix: "revoke-")
        // Anything in Drive may have been written by any device of the account: only plain hex gets in, and the core
        // checks every signature and drops whatever no chain from the root leads to.
        func lines(_ tag: String, _ notes: [GoogleAuth.Note]) -> [String] {
            notes.filter { !$0.text.isEmpty && $0.text.allSatisfy { $0.isASCII && $0.isHexDigit } }.map { "\(tag) \($0.text)" }
        }
        let all = [cache] + lines("c", certs.notes) + lines("v", revokes.notes)
        let merged = RRCCore.mergeTrust(root: root, cache: all.joined(separator: "\n") + "\n")
        if merged != cache { d.set(merged, forKey: "trust_cache") }
        if RRCCore.isTrusted(root: root, cache: merged, subject: subject, role: controller) {
            d.removeObject(forKey: "pend_code")
            d.removeObject(forKey: "pend_at")
            return nil
        }
        // Not approved yet: ask (again every 10 minutes while waiting).
        let now = Date().timeIntervalSince1970
        let asked = d.double(forKey: "pend_at")
        if asked <= now && now - asked < 600 { return nil }
        let zero = String(repeating: "0", count: 64)
        if let e = await GoogleAuth.shared.putNote(name: "req-1-\(subject)", text: "h=\(zero);n=\(deviceName)") { return e }
        d.set(now, forKey: "pend_at")
        d.set(RRCCore.approvalCode(subject: subject, root: root), forKey: "pend_code")
        return nil
    }
}
