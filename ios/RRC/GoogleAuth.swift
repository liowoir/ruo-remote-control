import AuthenticationServices
import CryptoKit
import UIKit

/// Google sign-in compatible with the PC and Android apps: the same OAuth "desktop" client, a loopback redirect
/// (opened inside ASWebAuthenticationSession so the app stays in front and its listener keeps running) + PKCE,
/// scopes openid email drive.appdata. Signing in registers this iPad's device public key as "dev-<hex>" in the
/// account's Drive app-data folder -- the list an owner-locked host admits.
final class GoogleAuth: NSObject, ASWebAuthenticationPresentationContextProviding {
    static let shared = GoogleAuth()
    struct Account { let sub: String, email: String }

    private let scope = "openid email https://www.googleapis.com/auth/drive.appdata"
    private var session: ASWebAuthenticationSession?
    private weak var window: UIWindow?

    var configured: Bool { !GoogleConfig.clientId.isEmpty && !GoogleConfig.clientSecret.isEmpty }

    var signedIn: Account? {
        guard Keychain.get("google_refresh") != nil, let sub = UserDefaults.standard.string(forKey: "g_sub") else { return nil }
        return Account(sub: sub, email: UserDefaults.standard.string(forKey: "g_email") ?? "")
    }

    func signOut() {
        Keychain.delete("google_refresh")
        UserDefaults.standard.removeObject(forKey: "g_sub")
        UserDefaults.standard.removeObject(forKey: "g_email")
    }

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor { window ?? ASPresentationAnchor() }

    /// done(account, error): account nil = not signed in; account + error = signed in but registering the device failed.
    func signIn(from window: UIWindow, devicePk: Data, deviceName: String, done: @escaping (Account?, String?) -> Void) {
        guard configured else { return done(nil, "這個版本沒有設定 Google 用戶端") }
        self.window = window
        let verifier = Self.b64url(Data((0..<32).map { _ in UInt8.random(in: 0...255) }))
        let state = Self.b64url(Data((0..<16).map { _ in UInt8.random(in: 0...255) }))
        let challenge = Self.b64url(Data(SHA256.hash(data: Data(verifier.utf8))))
        var finished = false
        var redirect = ""
        RRCCore.loopbackOnce(withTimeout: 300, ready: { [weak self] port in
            guard let self else { return }
            redirect = "http://127.0.0.1:\(port)"
            var c = URLComponents(string: "https://accounts.google.com/o/oauth2/v2/auth")!
            c.queryItems = [
                URLQueryItem(name: "response_type", value: "code"), URLQueryItem(name: "client_id", value: GoogleConfig.clientId),
                URLQueryItem(name: "redirect_uri", value: redirect), URLQueryItem(name: "scope", value: self.scope),
                URLQueryItem(name: "code_challenge", value: challenge), URLQueryItem(name: "code_challenge_method", value: "S256"),
                URLQueryItem(name: "access_type", value: "offline"), URLQueryItem(name: "prompt", value: "consent"),
                URLQueryItem(name: "state", value: state),
            ]
            let s = ASWebAuthenticationSession(url: c.url!, callbackURLScheme: "rrc") { _, error in
                // We close the sheet ourselves once the loopback got the code; only a user cancel ends up here first.
                if !finished, let e = error as? ASWebAuthenticationSessionError, e.code == .canceledLogin {
                    finished = true
                    done(nil, "Google 登入已取消")
                }
            }
            s.presentationContextProvider = self
            s.prefersEphemeralWebBrowserSession = false
            self.session = s
            s.start()
        }, done: { [weak self] line in
            guard let self, !finished else { return }
            finished = true
            self.session?.cancel()
            self.session = nil
            guard let line, let code = Self.param(line, "code") else { return done(nil, "Google 登入被取消或未授權") }
            guard Self.param(line, "state") == state else { return done(nil, "登入校驗失敗（state 不符）") }
            Task {
                let r = await self.finish(code: code, verifier: verifier, redirect: redirect, devicePk: devicePk, deviceName: deviceName)
                await MainActor.run { done(r.0, r.1) }
            }
        })
    }

    private func finish(code: String, verifier: String, redirect: String, devicePk: Data, deviceName: String) async -> (Account?, String?) {
        do {
            let tok = try await post("https://oauth2.googleapis.com/token", form: [
                "grant_type": "authorization_code", "code": code, "client_id": GoogleConfig.clientId,
                "client_secret": GoogleConfig.clientSecret, "redirect_uri": redirect, "code_verifier": verifier,
            ])
            guard let refresh = tok["refresh_token"] as? String, !refresh.isEmpty else {
                return (nil, "Google 未回傳更新權杖（請在同意畫面允許離線存取）")
            }
            guard let idToken = tok["id_token"] as? String, let claims = Self.jwtClaims(idToken),
                  let sub = claims["sub"] as? String, !sub.isEmpty else { return (nil, "Google 回應缺少帳號識別") }
            let email = claims["email"] as? String ?? ""
            Keychain.set("google_refresh", Data(refresh.utf8))
            UserDefaults.standard.set(sub, forKey: "g_sub")
            UserDefaults.standard.set(email, forKey: "g_email")
            let err = await registerDevice(pkHex: Hex.of(devicePk), name: deviceName)
            return (Account(sub: sub, email: email), err)
        } catch let e as HTTPError {
            return (nil, "Google 回應錯誤（\(e.code)）")
        } catch {
            return (nil, "連不上 Google（\(error.localizedDescription)）")
        }
    }

    // MARK: the account's Drive app-data folder

    struct Note { let id: String, name: String, text: String }

    /// A computer of this account, as it published itself ("host-<id>" file).
    struct RemoteHost {
        var hostId = "", name = "", identity = "", addrs: [String] = []
        var updated: TimeInterval = 0
    }

    /// Adds this device's key to the account's device list (no-op if present). Returns an error text, or nil.
    func registerDevice(pkHex: String, name: String) async -> String? {
        do {
            if try await files("name = 'dev-\(pkHex)'").isEmpty { try await create("dev-\(pkHex)", name) }
            return nil
        } catch { return driveError(error) }
    }

    /// Files whose name starts with `prefix`. Any device of the account may have written them: verify before believing.
    func listNotes(prefix: String) async -> (notes: [Note], error: String?) {
        do {
            return (try await files("name contains '\(prefix)'").filter { $0.name.hasPrefix(prefix) }, nil)
        } catch { return ([], driveError(error)) }
    }

    /// Creates or replaces a note. Returns an error text, or nil.
    func putNote(name: String, text: String) async -> String? {
        do {
            if let old = try await files("name = '\(name)'").first {
                let url = URL(string: "https://www.googleapis.com/drive/v3/files/")!.appendingPathComponent(old.id)
                _ = try await request(url, method: "PATCH", body: try JSONSerialization.data(withJSONObject: ["description": text]),
                                      type: "application/json; charset=UTF-8", access: try await accessToken())
            } else {
                try await create(name, text)
            }
            return nil
        } catch { return driveError(error) }
    }

    /// The account's computers.
    func listHosts() async -> (hosts: [RemoteHost], error: String?) {
        let r = await listNotes(prefix: "host-")
        let hosts = r.notes.compactMap { n -> RemoteHost? in
            guard let d = (try? JSONSerialization.jsonObject(with: Data(n.text.utf8))) as? [String: Any] else { return nil }
            var h = RemoteHost()
            h.hostId = String(n.name.dropFirst(5))
            h.name = d["n"] as? String ?? ""
            h.identity = d["i"] as? String ?? ""
            h.updated = (d["t"] as? NSNumber)?.doubleValue ?? 0
            h.addrs = d["a"] as? [String] ?? []
            return h
        }
        return (hosts, r.error)
    }

    private func files(_ query: String) async throws -> [Note] {
        var out: [Note] = [], page = ""
        repeat {
            var c = URLComponents(string: "https://www.googleapis.com/drive/v3/files")!
            c.queryItems = [URLQueryItem(name: "spaces", value: "appDataFolder"), URLQueryItem(name: "pageSize", value: "500"),
                            URLQueryItem(name: "fields", value: "nextPageToken,files(id,name,description)"), URLQueryItem(name: "q", value: query)]
            if !page.isEmpty { c.queryItems?.append(URLQueryItem(name: "pageToken", value: page)) }
            c.percentEncodedQuery = c.percentEncodedQuery?.replacingOccurrences(of: "+", with: "%2B")
            let list = try await request(c.url!, method: "GET", body: nil, type: nil, access: try await accessToken())
            for f in list["files"] as? [[String: Any]] ?? [] {
                out.append(Note(id: f["id"] as? String ?? "", name: f["name"] as? String ?? "", text: f["description"] as? String ?? ""))
            }
            page = list["nextPageToken"] as? String ?? ""
        } while !page.isEmpty
        return out
    }

    private func create(_ name: String, _ text: String) async throws {
        let meta: [String: Any] = ["name": name, "parents": ["appDataFolder"], "description": text]
        _ = try await request(URL(string: "https://www.googleapis.com/drive/v3/files")!, method: "POST",
                              body: try JSONSerialization.data(withJSONObject: meta), type: "application/json; charset=UTF-8",
                              access: try await accessToken())
    }

    private func accessToken() async throws -> String {
        guard let refresh = Keychain.get("google_refresh").flatMap({ String(data: $0, encoding: .utf8) }) else { throw HTTPError(code: 401, body: "") }
        let t = try await post("https://oauth2.googleapis.com/token", form: [
            "grant_type": "refresh_token", "refresh_token": refresh, "client_id": GoogleConfig.clientId,
            "client_secret": GoogleConfig.clientSecret,
        ])
        guard let access = t["access_token"] as? String, !access.isEmpty else { throw HTTPError(code: 401, body: "") }
        return access
    }

    private func driveError(_ error: Error) -> String {
        guard let e = error as? HTTPError else { return "連不上 Google（\(error.localizedDescription)）" }
        if e.code == 401 || e.body.contains("invalid_grant") { return "Google 登入已失效，請重新登入" }
        if e.code == 403, e.body.contains("accessNotConfigured") || e.body.contains("SERVICE_DISABLED") {
            return "Google Cloud 專案還沒啟用 Google Drive API"
        }
        if e.code == 403 { return "Google 拒絕存取 Drive（登入時沒有同意「應用程式資料」權限？請重新登入）" }
        return "Google Drive 回應錯誤 \(e.code)"
    }

    // MARK: plumbing

    struct HTTPError: Error { let code: Int, body: String }

    private func post(_ url: String, form: [String: String]) async throws -> [String: Any] {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        let body = form.map { "\($0.key)=\($0.value.addingPercentEncoding(withAllowedCharacters: allowed) ?? "")" }.joined(separator: "&")
        return try await request(URL(string: url)!, method: "POST", body: Data(body.utf8), type: "application/x-www-form-urlencoded", access: nil)
    }

    private func request(_ url: URL, method: String, body: Data?, type: String?, access: String?) async throws -> [String: Any] {
        var r = URLRequest(url: url, timeoutInterval: 20)
        r.httpMethod = method
        if let access { r.setValue("Bearer \(access)", forHTTPHeaderField: "Authorization") }
        if let body, let type {
            r.httpBody = body
            r.setValue(type, forHTTPHeaderField: "Content-Type")
        }
        let (data, resp) = try await URLSession.shared.data(for: r)
        let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(code) else { throw HTTPError(code: code, body: String(data: data, encoding: .utf8) ?? "") }
        if data.isEmpty { return [:] }
        return (try JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
    }

    private static func b64url(_ d: Data) -> String {
        d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private static func jwtClaims(_ jwt: String) -> [String: Any]? {
        let parts = jwt.split(separator: ".")
        guard parts.count >= 2 else { return nil }
        var s = String(parts[1]).replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        while s.count % 4 != 0 { s += "=" }
        guard let d = Data(base64Encoded: s) else { return nil }
        return (try? JSONSerialization.jsonObject(with: d)) as? [String: Any]
    }

    /// "GET /?state=..&code=.. HTTP/1.1" -> value of one query parameter.
    private static func param(_ requestLine: String, _ name: String) -> String? {
        let parts = requestLine.split(separator: " ")
        guard parts.count >= 2, let c = URLComponents(string: "http://x" + parts[1]) else { return nil }
        return c.queryItems?.first { $0.name == name }?.value
    }
}
