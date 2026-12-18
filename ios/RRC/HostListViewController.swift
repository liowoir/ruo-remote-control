import UIKit

/// Host list (LAN + paired), Google account, and the connect form.
final class HostListViewController: UIViewController, UITableViewDataSource, UITableViewDelegate, UITextFieldDelegate, AppListener {
    private let app = App.shared
    private let table = UITableView(frame: .zero, style: .insetGrouped)
    private let accountLabel = UILabel(), accountButton = UIButton(type: .system)
    private let target = UITextField(), password = UITextField(), server = UITextField()
    private let remember = UISwitch(), status = UILabel(), connectButton = UIButton(type: .system)
    private var discoverTimer: Timer?
    private var lan: [LanHost] = []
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

        for (f, hint) in [(target, "主機 ID（9 碼）或 IP 位址"), (password, "密碼（已綁 Google 帳號的主機不需要）"), (server, "信令伺服器（外網連線用，可留空）")] {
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

        let form = UIStackView(arrangedSubviews: [accountRow, target, password, rememberRow, server, bottom])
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
        discoverTimer = Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { _ in RRCCore.discover() }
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
                                      message: "登出後，已綁帳號的主機仍認得這台 iPad；要讓它失去權限，請從那個帳號的裝置清單移除。",
                                      preferredStyle: .alert)
            a.addAction(UIAlertAction(title: "登出", style: .destructive) { _ in
                GoogleAuth.shared.signOut()
                self.showGoogle()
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
                    ?? "已登入 \(acc.email)，這台 iPad 已加入帳號的裝置清單（主機約 1 分鐘內認得）"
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
        let lanKeys = Set(lan.map { $0.identity })
        paired = app.saved.filter { !lanKeys.contains($0.identity) }
        table.reloadData()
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
                status.text = GoogleAuth.shared.signedIn == nil ? "這台主機只接受同一個 Google 帳號的裝置：請先按上面的「Google 登入」"
                    : "這台主機的擁有者不是目前登入的帳號，或剛登入還沒同步（約 1 分鐘）"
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

    func numberOfSections(in tableView: UITableView) -> Int { 2 }

    func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        section == 0 ? "區網中的電腦" : "已配對的主機"
    }

    func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int { section == 0 ? lan.count : paired.count }

    func tableView(_ tableView: UITableView, cellForRowAt ip: IndexPath) -> UITableViewCell {
        let c = tableView.dequeueReusableCell(withIdentifier: "h") ?? UITableViewCell(style: .subtitle, reuseIdentifier: "h")
        if ip.section == 0 {
            let h = lan[ip.row]
            let isSaved = app.saved.contains { $0.identity == h.identity }
            c.textLabel?.text = h.name.isEmpty ? h.id : h.name
            c.detailTextLabel?.text = h.addr + "　區網" + (isSaved ? "　已配對" : "")
            c.detailTextLabel?.textColor = .systemTeal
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
        } else {
            let h = paired[ip.row]
            target.text = h.id.isEmpty ? h.addr : h.id
        }
        doConnect()
    }

    func tableView(_ tableView: UITableView, trailingSwipeActionsConfigurationForRowAt ip: IndexPath) -> UISwipeActionsConfiguration? {
        guard ip.section == 1 else { return nil }
        let h = paired[ip.row]
        let forget = UIContextualAction(style: .destructive, title: "忘記") { _, _, done in
            self.app.forget(h)
            done(true)
        }
        return UISwipeActionsConfiguration(actions: [forget])
    }
}
