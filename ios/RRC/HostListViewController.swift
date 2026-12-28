import UIKit

/// Host list (LAN + paired), Google account, and the connect form.
final class HostListViewController: UIViewController, UITableViewDataSource, UITableViewDelegate, UITextFieldDelegate, AppListener {
    private let app = App.shared
    private let table = UITableView(frame: .zero, style: .insetGrouped)
    private let accountLabel = UILabel(), accountButton = UIButton(type: .system)
    private let target = UITextField(), password = UITextField(), server = UITextField()
    private let remember = UISwitch(), status = UILabel(), connectButton = UIButton(type: .system)
    private let approval = UILabel()
    private var discoverTimer: Timer?
    private var lan: [LanHost] = []
    private var account: [AccountHost] = []
    private var paired: [SavedHost] = []

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "RRC 遠端"
        navigationItem.rightBarButtonItem = UIBarButtonItem(image: UIImage(systemName: "slider.horizontal.3"), style: .plain, target: self, action: #selector(showQuality))
        view.backgroundColor = .systemBackground
        navigationController?.navigationBar.prefersLargeTitles = true

        accountLabel.font = .preferredFont(forTextStyle: .subheadline)
        accountLabel.textColor = .secondaryLabel
        accountLabel.numberOfLines = 2
        accountButton.addTarget(self, action: #selector(onGoogle), for: .touchUpInside)
        let accountRow = UIStackView(arrangedSubviews: [accountLabel, accountButton])
        accountRow.spacing = 12
        accountButton.setContentHuggingPriority(.required, for: .horizontal)

        for (f, hint) in [(target, "主機 ID（9 碼）或 IP 位址"), (password, "密碼或連接碼（同一個 Google 帳號的主機不需要）"), (server, "信令伺服器（外網連線用，可留空）")] {
            f.placeholder = hint
            f.borderStyle = .roundedRect
            f.autocorrectionType = .no
            f.autocapitalizationType = .none
            f.delegate = self
        }
        password.isSecureTextEntry = true
        target.text = UserDefaults.standard.string(forKey: "last")
        server.text = UserDefaults.standard.string(forKey: "server")
        remember.isOn = true
        let rememberLabel = UILabel()
        rememberLabel.text = "記住這台 iPad（之後不用再輸入密碼）"
        rememberLabel.font = .preferredFont(forTextStyle: .footnote)
        rememberLabel.textColor = .secondaryLabel
        let rememberRow = UIStackView(arrangedSubviews: [remember, rememberLabel])
        rememberRow.spacing = 8

        connectButton.setTitle("連線", for: .normal)
        connectButton.titleLabel?.font = .preferredFont(forTextStyle: .headline)
        connectButton.configuration = .borderedProminent()
        connectButton.addTarget(self, action: #selector(doConnect), for: .touchUpInside)
        status.font = .preferredFont(forTextStyle: .footnote)
        status.textColor = .secondaryLabel
        status.numberOfLines = 0
        let bottom = UIStackView(arrangedSubviews: [status, connectButton])
        bottom.spacing = 12
        bottom.alignment = .center
        connectButton.setContentHuggingPriority(.required, for: .horizontal)

        // A new iPad waits for the owner's approval: stays visible whatever the status line says.
        approval.font = .preferredFont(forTextStyle: .headline)
        approval.textColor = .systemYellow
        approval.numberOfLines = 0
        approval.isHidden = true

        let form = UIStackView(arrangedSubviews: [accountRow, approval, target, password, rememberRow, server, bottom])
        form.axis = .vertical
        form.spacing = 10
        form.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(form)

        table.dataSource = self
        table.delegate = self
        table.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(table)
        let g = view.safeAreaLayoutGuide
        NSLayoutConstraint.activate([
            form.leadingAnchor.constraint(equalTo: g.leadingAnchor, constant: 20),
            form.trailingAnchor.constraint(equalTo: g.trailingAnchor, constant: -20),
            form.topAnchor.constraint(equalTo: g.topAnchor, constant: 8),
            table.topAnchor.constraint(equalTo: form.bottomAnchor, constant: 8),
            table.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            table.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            table.bottomAnchor.constraint(equalTo: view.bottomAnchor),
        ])
        showGoogle()
        app.ensureStarted(server: server.text ?? "")
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        app.listener = self
        connectButton.isEnabled = true
        refresh()
        RRCCore.discover()
        discoverTimer?.invalidate()
        discoverTimer = Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { [weak self] _ in
            guard UIApplication.shared.applicationState == .active else { return }
            RRCCore.discover()
            self?.app.refreshAccount()
        }
        app.refreshAccount()
        if app.resumePending {
            connectButton.isEnabled = false
            app.resumeSession()
            status.text = "剛才離開了 App，正在重新連線…"
        }
        #if DEBUG
        Preview.run(from: self)
        #endif
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        discoverTimer?.invalidate()
        discoverTimer = nil
    }

    func textFieldShouldReturn(_ f: UITextField) -> Bool {
        f.resignFirstResponder()
        if f === target || f === password { doConnect() }
        return true
    }

    private func showGoogle() {
        if let a = GoogleAuth.shared.signedIn {
            accountLabel.text = "Google 帳號：\(a.email)"
            accountButton.setTitle("登出", for: .normal)
        } else {
            accountLabel.text = "Google 帳號：未登入（已綁帳號的主機只接受同帳號裝置）"
            accountButton.setTitle("Google 登入", for: .normal)
        }
    }

    @objc private func onGoogle() {
        if GoogleAuth.shared.signedIn != nil {
            let a = UIAlertController(title: "登出 Google？",
                                      message: "登出後看不到帳號裡的電腦，但已經核准過的這台 iPad 仍然可以連線。",
                                      preferredStyle: .alert)
            a.addAction(UIAlertAction(title: "登出", style: .destructive) { _ in
                GoogleAuth.shared.signOut()
                self.app.signedOut()
                self.showGoogle()
                self.refresh()
            })
            a.addAction(UIAlertAction(title: "取消", style: .cancel))
            present(a, animated: true)
            return
        }
        guard let w = view.window else { return }
        accountButton.isEnabled = false
        accountLabel.text = "請在跳出的視窗完成 Google 登入…"
        GoogleAuth.shared.signIn(from: w, devicePk: app.publicKey, deviceName: app.deviceName) { [weak self] acc, err in
            guard let self else { return }
            self.accountButton.isEnabled = true
            self.showGoogle()
            if let acc {
                self.status.text = err.map { "已登入，但登記這台 iPad 失敗：\($0)" }
                    ?? "已登入 \(acc.email)"
                self.app.refreshAccount(force: true)
            } else {
                self.status.text = err
            }
        }
    }

    @objc private func showQuality() {
        let nav = UINavigationController(rootViewController: QualityViewController())
        nav.modalPresentationStyle = .formSheet
        present(nav, animated: true)
    }

    @objc private func doConnect() {
        let t = (target.text ?? "").trimmingCharacters(in: .whitespaces)
        guard !t.isEmpty else {
            status.text = "請輸入主機 ID 或 IP，或從清單選一台"
            return
        }
        let srv = (server.text ?? "").trimmingCharacters(in: .whitespaces)
        UserDefaults.standard.set(t, forKey: "last")
        UserDefaults.standard.set(srv, forKey: "server")
        view.endEditing(true)
        connectButton.isEnabled = false
        status.text = "連線中…"
        app.connect(target: t, password: password.text ?? "", remember: remember.isOn, server: srv)
    }

    private func refresh() {
        lan = app.lanHosts
        var seen = Set(lan.map { $0.identity })
        let old = Date().timeIntervalSince1970 - 45 * 86400
        account = app.accountHosts.filter { !seen.contains($0.identity) && ($0.updated == 0 || $0.updated > old) }.map { app.pick($0) }
        seen.formUnion(account.map { $0.host.identity })
        paired = app.saved.filter { !seen.contains($0.identity) }
        table.reloadData()
        let code = SignedControl.shared.pendingCode
        approval.isHidden = code.isEmpty
        approval.text = "⏳ 等待核准，確認碼 \(code)\n已核准過的電腦會跳出 RRC 視窗；兩邊的確認碼一樣，就在電腦上按「核准」。"
        if code.isEmpty && !app.accountError.isEmpty && app.accountHosts.isEmpty { status.text = app.accountError }
    }

    // MARK: AppListener

    func appHostsChanged() { refresh() }

    func appState(_ state: Int, reason: Int, text: String) {
        switch state {
        case RRCState.contacting.rawValue: status.text = "向伺服器查詢主機…"
        case RRCState.punching.rawValue: status.text = "建立點對點連線…"
        case RRCState.handshaking.rawValue: status.text = "交換金鑰…"
        case RRCState.authenticating.rawValue: status.text = "驗證中…"
        case RRCState.connected.rawValue:
            status.text = "已連線"
            password.text = ""
            let s = StreamViewController()
            s.modalPresentationStyle = .fullScreen
            present(s, animated: true)
        case RRCState.failed.rawValue:
            connectButton.isEnabled = true
            if reason == Fail.accountRejected {
                if GoogleAuth.shared.signedIn == nil {
                    status.text = "這台主機只接受同一個 Google 帳號的裝置：請先按上面的「Google 登入」"
                } else if !SignedControl.shared.pendingCode.isEmpty {
                    status.text = "這台 iPad 還沒核准：請先在電腦上按「核准」，再連線一次"
                } else {
                    status.text = "這台主機的擁有者不是目前登入的帳號，或剛核准還沒同步（約 1 分鐘）"
                }
                app.refreshAccount(force: true)
            } else {
                status.text = text
            }
            if reason == Fail.passwordRequired { password.becomeFirstResponder() }
        case RRCState.closed.rawValue:
            connectButton.isEnabled = true
            status.text = "已中斷連線"
        default: break
        }
    }

    func appToast(_ text: String) { status.text = text }

    // MARK: table

    func numberOfSections(in tableView: UITableView) -> Int { 3 }

    func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        if section == 1 && account.isEmpty { return nil }
        return ["區網中的電腦", "帳號裡的其他電腦", "已配對的主機"][section]
    }

    func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int { [lan.count, account.count, paired.count][section] }

    func tableView(_ tableView: UITableView, cellForRowAt ip: IndexPath) -> UITableViewCell {
        let c = tableView.dequeueReusableCell(withIdentifier: "h") ?? UITableViewCell(style: .subtitle, reuseIdentifier: "h")
        if ip.section == 0 {
            let h = lan[ip.row]
            let isSaved = app.saved.contains { $0.identity == h.identity }
            c.textLabel?.text = h.name.isEmpty ? h.id : h.name
            c.detailTextLabel?.text = h.addr + "　區網" + (isSaved ? "　已配對" : "")
            c.detailTextLabel?.textColor = .systemTeal
        } else if ip.section == 1 {
            let h = account[ip.row]
            c.textLabel?.text = h.host.name.isEmpty ? h.host.hostId : h.host.name
            c.detailTextLabel?.text = h.addr + "　" + h.tag
            c.detailTextLabel?.textColor = h.reachable ? .systemTeal : .secondaryLabel
        } else {
            let h = paired[ip.row]
            c.textLabel?.text = h.name.isEmpty ? h.id : h.name
            c.detailTextLabel?.text = (h.id.isEmpty ? h.addr : h.id) + "　已配對"
            c.detailTextLabel?.textColor = .secondaryLabel
        }
        return c
    }

    func tableView(_ tableView: UITableView, didSelectRowAt ip: IndexPath) {
        tableView.deselectRow(at: ip, animated: true)
        if ip.section == 0 {
            target.text = lan[ip.row].addr
        } else if ip.section == 1 {
            target.text = account[ip.row].addr
        } else {
            let h = paired[ip.row]
            target.text = h.id.isEmpty ? h.addr : h.id
        }
        doConnect()
    }

    func tableView(_ tableView: UITableView, trailingSwipeActionsConfigurationForRowAt ip: IndexPath) -> UISwipeActionsConfiguration? {
        guard ip.section == 2 else { return nil }
        let h = paired[ip.row]
        let forget = UIContextualAction(style: .destructive, title: "忘記") { _, _, done in
            self.app.forget(h)
            done(true)
        }
        return UISwipeActionsConfiguration(actions: [forget])
    }
}
