import UIKit

/// FailReason values from core/client.h that the UI reacts to.
enum Fail {
    static let passwordRequired = 4, wrongPassword = 5, hostKeyChanged = 6, accountRejected = 12, deviceKindOff = 13
}

struct SavedHost: Codable, Equatable {
    var identity: String, name: String, id: String, addr: String
}

struct LanHost {
    var identity: String, name: String, id: String, addr: String
}

/// A computer of the signed-in account, with the address this iPad can use right now.
struct AccountHost {
    var host: GoogleAuth.RemoteHost, addr: String, tag: String, reachable: Bool
}

/// Whichever screen is in front. Everything arrives on the main queue.
protocol AppListener: AnyObject {
    func appState(_ state: Int, reason: Int, text: String)
    func appHostsChanged()
    func appConfig()
    func appCursor(x: Int, y: Int, visible: Bool)
    func appCursorImage(_ image: UIImage, hot: CGPoint)
    func appToast(_ text: String)
}

extension AppListener {
    func appState(_ state: Int, reason: Int, text: String) {}
    func appHostsChanged() {}
    func appConfig() {}
    func appCursor(x: Int, y: Int, visible: Bool) {}
    func appCursorImage(_ image: UIImage, hot: CGPoint) {}
    func appToast(_ text: String) {}
}

/// App-wide state: device identity, settings, saved / discovered hosts, the native session (like Flux.java on Android).
final class App: NSObject, RRCCoreDelegate {
    static let shared = App()

    weak var listener: AppListener?
    let seed: Data
    var lanHosts: [LanHost] = []
    private(set) var saved: [SavedHost] = []
    var state = 0
    var videoW = 0, videoH = 0, display = 0, displayCount = 1
    private(set) var accountHosts: [GoogleAuth.RemoteHost] = []
    private(set) var accountError = ""
    private var accountBusy = false, accountAt: TimeInterval = -1000
    private var socketStale = false            // iOS may close the socket of a suspended app
    private var lastConnect: (() -> Void)?     // to pick a session up again after a trip to another app
    private(set) var resumePending = false
    private var nativeServer: String?
    private var targetName = "", targetId = "", targetAddr = ""
    private let defaults = UserDefaults.standard

    private override init() {
        if let s = Keychain.get("identity"), s.count == 32 {
            seed = s
        } else {
            var b = [UInt8](repeating: 0, count: 32)
            _ = SecRandomCopyBytes(kSecRandomDefault, 32, &b)
            seed = Data(b)
            Keychain.set("identity", seed)
        }
        super.init()
        if let d = defaults.data(forKey: "hosts"), let h = try? JSONDecoder().decode([SavedHost].self, from: d) { saved = h }
        RRCCore.setDelegate(self)
        NotificationCenter.default.addObserver(forName: UIApplication.didEnterBackgroundNotification, object: nil, queue: .main) { [weak self] _ in
            self?.socketStale = true
        }
        NotificationCenter.default.addObserver(forName: UIApplication.willEnterForegroundNotification, object: nil, queue: .main) { [weak self] _ in
            guard let self, !self.busy else { return }
            self.restartIfStale()
        }
    }

    /// Connecting or connected.
    private var busy: Bool { state >= RRCState.contacting.rawValue && state <= RRCState.connected.rawValue }

    private func restartIfStale() {
        guard socketStale, let server = nativeServer else { return }
        nativeServer = nil
        ensureStarted(server: server)
    }

    var deviceName: String {
        get { defaults.string(forKey: "device_name") ?? UIDevice.current.name }
        set { defaults.set(newValue, forKey: "device_name") }
    }
    var publicKey: Data { RRCCore.publicKey(forSeed: seed) }
    var touchpad: Bool {
        get { defaults.bool(forKey: "touchpad") }
        set { defaults.set(newValue, forKey: "touchpad") }
    }

    var quality: StreamQuality {
        get {
            var q = defaults.data(forKey: "quality").flatMap { try? JSONDecoder().decode(StreamQuality.self, from: $0) } ?? StreamQuality()
            q.validate()
            return q
        }
        set { if let data = try? JSONEncoder().encode(newValue) { defaults.set(data, forKey: "quality") } }
    }

    /// (Re)creates the native endpoint when the signaling-server setting changes.
    func ensureStarted(server: String) {
        if nativeServer == server { return }
        let px = UIScreen.main.nativeBounds.size
        let w = Int(max(px.width, px.height)), h = Int(min(px.width, px.height))
        let fps = min(120, max(30, UIScreen.main.maximumFramesPerSecond))
        guard RRCCore.start(withSeed: seed, deviceName: deviceName, server: server, maxWidth: w, maxHeight: h, fps: fps, maxKbps: 0) else {
            listener?.appToast("無法啟動連線，請重新開啟 App")
            return
        }
        nativeServer = server
        socketStale = false
        quality.apply()
    }

    // MARK: the account's computers (same Wi-Fi or Tailscale)

    /// Re-reads certificates and the account's computer list in the background (at most every 20 s unless forced).
    func refreshAccount(force: Bool = false) {
        let now = ProcessInfo.processInfo.systemUptime
        guard GoogleAuth.shared.signedIn != nil, !accountBusy, force || now - accountAt >= 20 else { return }
        accountBusy = true
        let subject = Hex.of(publicKey), name = deviceName
        Task {
            let trustError = await SignedControl.shared.refresh(subject: subject, deviceName: name)
            let r = await GoogleAuth.shared.listHosts()
            await MainActor.run {
                self.accountBusy = false
                self.accountAt = ProcessInfo.processInfo.systemUptime
                self.accountError = r.error ?? trustError ?? ""
                if r.error == nil { self.accountHosts = r.hosts }
                self.listener?.appHostsChanged()
            }
        }
    }

    func signedOut() {
        accountHosts = []
        accountError = ""
        accountAt = -1000
    }

    private static func ip4(_ s: String) -> UInt32? {
        let p = (s.split(separator: ":").first ?? "").split(separator: ".").compactMap { UInt8($0) }
        return p.count == 4 ? p.reduce(0) { $0 << 8 | UInt32($1) } : nil
    }

    /// Which of a computer's addresses this iPad can reach: the same network first, else Tailscale (if it is on).
    func pick(_ h: GoogleAuth.RemoteHost) -> AccountHost {
        func tailscale(_ ip: UInt32) -> Bool { ip & 0xFFC0_0000 == 0x6440_0000 }
        let nets = RRCCore.localAddresses().compactMap { s -> (ip: UInt32, mask: UInt32)? in
            let p = s.split(separator: "/").compactMap { UInt32($0) }
            return p.count == 2 ? (ip: p[0], mask: p[1]) : nil
        }
        var lan: String?, ts: String?
        for a in h.addrs {
            guard let ip = Self.ip4(a) else { continue }
            if tailscale(ip) {
                ts = ts ?? a
            } else if lan == nil && nets.contains(where: { $0.mask != 0 && !tailscale($0.ip) && $0.ip & $0.mask == ip & $0.mask }) {
                lan = a
            }
        }
        if let lan { return AccountHost(host: h, addr: lan, tag: "區網", reachable: true) }
        if let ts {
            let on = nets.contains { tailscale($0.ip) }
            return AccountHost(host: h, addr: ts, tag: on ? "Tailscale" : "要先開啟 Tailscale", reachable: on)
        }
        return AccountHost(host: h, addr: h.addrs.first ?? "", tag: "不在同一個網路", reachable: false)
    }

    /// The session ended because the app was away: connect to the same computer once more.
    func resumeSession() {
        resumePending = false
        lastConnect?()
    }

    func connect(target: String, password: String, remember: Bool, server: String) {
        resumePending = false
        restartIfStale()
        ensureStarted(server: server)
        guard nativeServer == server else { return }
        // (a paired or approved iPad needs no password the second time)
        lastConnect = { [weak self] in self?.connect(target: target, password: "", remember: remember, server: server) }
        quality.apply()
        let isId = target.range(of: "^\\d{6,12}$", options: .regularExpression) != nil
        var direct = isId ? "" : target
        var pin: Data?
        targetName = target
        for h in lanHosts where h.addr == target || h.id == target {
            targetName = h.name
            if !isId { direct = h.addr }
        }
        for h in saved where (isId && h.id == target) || (!isId && h.addr == direct) {
            pin = Hex.parse(h.identity)
            targetName = h.name
        }
        var hints = saved.filter { isId && $0.id == target && !$0.addr.isEmpty }.map { $0.addr }
        // A computer of the signed-in account publishes its current identity: that is the trusted one, so a stale pin
        // from an earlier pairing (reinstalled host) never blocks the connection.
        if let a = accountHosts.first(where: { isId ? $0.hostId == target : $0.addrs.contains(direct) }), let key = Hex.parse(a.identity), key.count == 32 {
            pin = key
            if !a.name.isEmpty { targetName = a.name }
            if isId { hints += a.addrs }
        }
        targetId = isId ? target : ""
        targetAddr = direct
        SignedControl.shared.prepareBundle(subject: Hex.of(publicKey))
        RRCCore.connect(hostId: isId ? target : "", direct: direct, password: password, remember: remember, pinnedKey: pin, hints: hints)
    }

    func forget(_ h: SavedHost) {
        saved.removeAll { $0 == h }
        store()
    }

    private func store() {
        if let d = try? JSONEncoder().encode(saved) { defaults.set(d, forKey: "hosts") }
        listener?.appHostsChanged()
    }

    // MARK: RRCCoreDelegate (main queue)

    func rrcState(_ state: Int, reason: Int, text: String) {
        if state == RRCState.failed.rawValue && self.state == RRCState.connected.rawValue && socketStale { resumePending = true }
        self.state = state
        listener?.appState(state, reason: reason, text: text)
    }

    func rrcDiscoveredHostId(_ hostId: String, name: String, address: String, identity: Data) {
        let key = Hex.of(identity)
        if let i = lanHosts.firstIndex(where: { $0.identity == key }) {
            lanHosts[i].addr = address
            return
        }
        lanHosts.append(LanHost(identity: key, name: name, id: hostId, addr: address))
        listener?.appHostsChanged()
    }

    func rrcHostKey(_ key: Data) {
        let hex = Hex.of(key)
        var h = saved.first { $0.identity == hex } ?? SavedHost(identity: hex, name: "", id: "", addr: "")
        h.name = targetName
        if !targetId.isEmpty { h.id = targetId }
        if !targetAddr.isEmpty { h.addr = targetAddr }
        saved.removeAll { $0.identity == hex }
        saved.append(h)
        store()
    }

    func rrcConfigWidth(_ width: Int, height: Int, display: Int, displayCount count: Int) {
        videoW = width
        videoH = height
        self.display = display
        displayCount = count
        listener?.appConfig()
    }

    func rrcCursorX(_ x: Int, y: Int, visible: Bool) { listener?.appCursor(x: x, y: y, visible: visible) }

    func rrcCursorImage(_ image: CGImage, hotX: Int, hotY: Int) {
        listener?.appCursorImage(UIImage(cgImage: image), hot: CGPoint(x: hotX, y: hotY))
    }

    func rrcClipText(_ text: String) {
        UIPasteboard.general.string = text
        listener?.appToast("已同步主機的剪貼簿文字")
    }
}

enum Hex {
    static func of(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }
    static func parse(_ s: String) -> Data? {
        guard s.count % 2 == 0 else { return nil }
        var out = Data()
        var i = s.startIndex
        while i < s.endIndex {
            let j = s.index(i, offsetBy: 2)
            guard let b = UInt8(s[i..<j], radix: 16) else { return nil }
            out.append(b)
            i = j
        }
        return out
    }
}

/// Small Keychain wrapper (device identity seed, Google refresh token): this device only, after first unlock.
enum Keychain {
    private static func query(_ key: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "com.ruoruo.rrc", kSecAttrAccount as String: key]
    }

    static func get(_ key: String) -> Data? {
        var q = query(key)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var out: AnyObject?
        return SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess ? out as? Data : nil
    }

    static func set(_ key: String, _ data: Data) {
        SecItemDelete(query(key) as CFDictionary)
        var q = query(key)
        q[kSecValueData as String] = data
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(q as CFDictionary, nil)
    }

    static func delete(_ key: String) { SecItemDelete(query(key) as CFDictionary) }
}
