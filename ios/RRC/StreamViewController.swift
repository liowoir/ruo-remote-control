import AVFoundation
import GameController
import UIKit

/// The remote screen. Both finger modes use a bounded absolute cursor. Mouse /
/// trackpad: absolute pointer, or locked (relative, for game cameras). Hardware keyboard -> scancodes; soft keyboard
/// -> text. Game controllers -> virtual Xbox pads on the host.
final class StreamViewController: UIViewController, AppListener, UIGestureRecognizerDelegate, UIPointerInteractionDelegate {
    private let app = App.shared
    private let video = VideoView()
    private let surface = UIView()
    private let finger = FingerInput(target: nil, action: nil)
    private var zoom: CGFloat = 1, pan = CGPoint.zero
    private var lastLocalMove: TimeInterval = -1
    private var pawPosition: CGPoint = {
        let d = UserDefaults.standard
        return CGPoint(x: d.object(forKey: "paw_x") == nil ? 1 : d.double(forKey: "paw_x"),
                       y: d.object(forKey: "paw_y") == nil ? 0 : d.double(forKey: "paw_y"))
    }()
    private var observers: [NSObjectProtocol] = []
    private var heldKeys: [Int: Bool] = [:]
    private var sessionActive = false
    private let cursorView = UIImageView()
    private let statsLabel = UILabel(), toastLabel = UILabel()
    private let menuButton = UIButton(type: .system)
    private var picker: PawPicker?
    private let keyboard = KeyboardProxy()
    private var statTimer: Timer?, padTimer: Timer?
    private var showStats = false
    private var pointerLocked = false { didSet { setNeedsUpdateOfPrefersPointerLocked() } }
    private var mouseActive = false  // a mouse/trackpad is being used (show the host's cursor)
    private var cursorPos = CGPoint(x: 32768, y: 32768), cursorVisible = true, cursorHot = CGPoint.zero
    private var relRemainder = CGPoint.zero, wheelRemainder = CGPoint.zero
    private var pointerButtons: [ObjectIdentifier: Int] = [:]
    private var pads: [ObjectIdentifier: Int] = [:]

    override var prefersStatusBarHidden: Bool { true }
    override var prefersHomeIndicatorAutoHidden: Bool { true }
    override var preferredScreenEdgesDeferringSystemGestures: UIRectEdge { .all }
    override var prefersPointerLocked: Bool { pointerLocked }
    override var canBecomeFirstResponder: Bool { true }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        surface.frame = view.bounds
        surface.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        surface.clipsToBounds = true
        surface.isMultipleTouchEnabled = true
        view.addSubview(surface)
        video.frame = surface.bounds
        video.isUserInteractionEnabled = false
        video.displayLayer.videoGravity = .resizeAspect
        video.isMultipleTouchEnabled = true
        surface.addSubview(video)
        cursorView.isUserInteractionEnabled = false
        cursorView.isHidden = true
        view.addSubview(cursorView)

        statsLabel.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
        statsLabel.textColor = .white
        statsLabel.backgroundColor = UIColor.black.withAlphaComponent(0.5)
        statsLabel.numberOfLines = 0
        statsLabel.isHidden = true
        statsLabel.frame = CGRect(x: 12, y: 12, width: 360, height: 40)
        view.addSubview(statsLabel)

        toastLabel.font = .preferredFont(forTextStyle: .subheadline)
        toastLabel.textColor = .white
        toastLabel.backgroundColor = UIColor.black.withAlphaComponent(0.7)
        toastLabel.textAlignment = .center
        toastLabel.numberOfLines = 0
        toastLabel.layer.cornerRadius = 10
        toastLabel.clipsToBounds = true
        toastLabel.alpha = 0
        view.addSubview(toastLabel)

        menuButton.setImage(UIImage(systemName: "pawprint.fill"), for: .normal)
        menuButton.backgroundColor = UIColor.black.withAlphaComponent(0.5)
        menuButton.layer.cornerRadius = 24
        menuButton.accessibilityLabel = "串流選單，可拖曳移動"
        let pawDrag = UIPanGestureRecognizer(target: self, action: #selector(dragPaw(_:)))
        menuButton.addGestureRecognizer(pawDrag)
        let pawHold = UILongPressGestureRecognizer(target: self, action: #selector(holdPaw(_:)))
        pawHold.minimumPressDuration = 0.35
        menuButton.addGestureRecognizer(pawHold)
        menuButton.tintColor = UIColor.white.withAlphaComponent(0.6)
        menuButton.addTarget(self, action: #selector(showMenu), for: .touchUpInside)
        menuButton.frame = CGRect(x: 0, y: 0, width: 48, height: 48)
        view.addSubview(menuButton)

        keyboard.frame = CGRect(x: -10, y: -10, width: 1, height: 1)
        view.addSubview(keyboard)

        setupGestures()
        surface.addInteraction(UIPointerInteraction(delegate: self))
        RRCCore.setDisplayLayer(video.displayLayer)
        setupControllers()
        setupMice()
        observe(UIApplication.willResignActiveNotification) { [weak self] _ in self?.suspendSession() }
        observe(UIApplication.didBecomeActiveNotification) { [weak self] _ in self?.resumeSession() }
        observe(UIWindow.didBecomeKeyNotification) { [weak self] _ in
            guard let self, self.sessionActive else { return }
            RRCCore.refresh()
        }
    }

    deinit { for observer in observers { NotificationCenter.default.removeObserver(observer) } }

    private func observe(_ name: Notification.Name, _ block: @escaping (Notification) -> Void) {
        observers.append(NotificationCenter.default.addObserver(forName: name, object: nil, queue: .main, using: block))
    }

    private var pawBounds: CGRect {
        view.bounds.inset(by: view.safeAreaInsets).insetBy(dx: 28, dy: 28)
    }

    private func placePaw() {
        let r = pawBounds
        menuButton.center = CGPoint(x: r.minX + max(0, min(1, pawPosition.x)) * max(0, r.width),
                                    y: r.minY + max(0, min(1, pawPosition.y)) * max(0, r.height))
    }

    @objc private func dragPaw(_ gesture: UIPanGestureRecognizer) {
        let d = gesture.translation(in: view)
        gesture.setTranslation(.zero, in: view)
        let r = pawBounds
        pawPosition = CGPoint(x: min(1, max(0, (menuButton.center.x + d.x - r.minX) / max(1, r.width))),
                              y: min(1, max(0, (menuButton.center.y + d.y - r.minY) / max(1, r.height))))
        placePaw()
        if gesture.state == .ended || gesture.state == .cancelled {
            UserDefaults.standard.set(Double(pawPosition.x), forKey: "paw_x")
            UserDefaults.standard.set(Double(pawPosition.y), forKey: "paw_y")
        }
    }

    @objc private func holdPaw(_ gesture: UILongPressGestureRecognizer) {
        let p = gesture.location(in: view)
        switch gesture.state {
        case .began: openPicker()
        case .changed: picker?.hover(p)
        default:
            let choice = picker?.finish(gesture.state == .ended ? p : nil)
            picker = nil
            switch choice {
            case .close?: endSession()
            case .screen(let index)?: switchDisplay(index)
            case .key(let key)?: sendQuick(key)
            case nil: break
            }
        }
    }

    func openPicker() {
        _ = picker?.finish(nil)
        picker = PawPicker(in: view, paw: menuButton.frame, screens: app.displayCount, current: app.display)
    }

    private func endSession() {
        RRCCore.disconnect()
        dismiss(animated: true)
    }

    private func switchDisplay(_ index: Int) {
        guard index != app.display else { return }
        releaseInputs()
        RRCCore.setDisplay(index)
    }

    private func sendQuick(_ key: QuickKey) {
        guard sessionActive else { return }
        key.send()
        toast("已送出 \(key.title)")
    }

    private func releaseInputs() {
        finger.cancelInput()
        for (scan, extended) in heldKeys { RRCCore.key(scan, extended: extended, down: false) }
        heldKeys.removeAll()
        for b in Set(pointerButtons.values) { RRCCore.mouseButton(b, down: false) }
        pointerButtons.removeAll()
        // Includes buttons held by a locked GCMouse.
        for b in 1...3 { RRCCore.mouseButton(b, down: false) }
    }

    private func suspendSession() {
        guard sessionActive else { return }
        sessionActive = false
        releaseInputs()
        pointerLocked = false
        for i in pads.values { RRCCore.gamepadAttach(i, attached: false) }
        RRCCore.setPlaybackActive(false)
    }

    private func resumeSession() {
        guard view.window != nil, app.state == RRCState.connected.rawValue,
              UIApplication.shared.applicationState == .active,
              !(presentedViewController is SettingsNavigationController) else { return }
        let wasActive = sessionActive
        sessionActive = true
        RRCCore.setPlaybackActive(true)
        if !wasActive {
            for i in pads.values { RRCCore.gamepadAttach(i, attached: true) }
            for c in GCController.controllers() { attachPad(c) }
        }
        sendAllPads()
        RRCCore.refresh()
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        let safe = view.safeAreaInsets
        placePaw()
        applyZoom()
        let w = min(view.bounds.width - 40, 520)
        toastLabel.frame = CGRect(x: (view.bounds.width - w) / 2, y: view.bounds.height - 110 - safe.bottom, width: w, height: 60)
        placeCursor()
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        app.listener = self
        becomeFirstResponder()
        statTimer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in self?.updateStats() }
        // Pad states travel as datagrams: repeat them every 100 ms so a lost one can't leave a button held.
        padTimer = Timer.scheduledTimer(withTimeInterval: 0.1, repeats: true) { [weak self] _ in self?.sendAllPads() }
        UIApplication.shared.isIdleTimerDisabled = true
        RRCCore.setDisplayLayer(video.displayLayer)
        resumeSession()
        toast(app.touchpad ? "拖動游標：滑動移動，點一下左鍵，連點後按住可拖曳。貓掌點一下開選單，按住可切螢幕、送快速鍵。"
                           : "觸控：點哪裡按哪裡，拖動為左鍵拖曳，長按右鍵。貓掌點一下開選單，按住可切螢幕、送快速鍵。")
        if app.state != RRCState.connected.rawValue { dismiss(animated: true) }
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        statTimer?.invalidate()
        padTimer?.invalidate()
        suspendSession()
        UIApplication.shared.isIdleTimerDisabled = false
        keyboard.resignFirstResponder()
        for (_, i) in pads { RRCCore.gamepadAttach(i, attached: false) }
        pads.removeAll()
        RRCCore.setDisplayLayer(nil)
    }

    // MARK: menu

    @objc private func showMenu() {
        guard presentedViewController == nil else { return }
        releaseInputs()
        let sheet = UIAlertController(title: "串流選單", message: nil, preferredStyle: .actionSheet)
        func add(_ title: String, _ action: @escaping () -> Void) {
            sheet.addAction(UIAlertAction(title: title, style: .default) { _ in action() })
        }
        add("畫質、流量與聲音") { [weak self] in
            let settings = QualityViewController()
            settings.onApplied = { [weak self] in self?.toast("已套用畫質與聲音設定") }
            self?.showSettings(settings)
        }
        add("手勢設定") { [weak self] in self?.showSettings(GestureSettingsViewController()) }
        add("顯示鍵盤") { [weak self] in self?.keyboard.becomeFirstResponder() }
        add("快速鍵…") { [weak self] in self?.showQuickKeys() }
        add(app.touchpad ? "切換成：觸控模式" : "切換成：拖動游標") { [weak self] in
            guard let self else { return }
            self.app.touchpad.toggle()
            self.placeCursor()
            self.toast(self.app.touchpad ? "拖動游標模式" : "觸控模式")
        }
        if app.displayCount > 1 {
            add("切換主機螢幕（目前 \(app.display + 1)/\(app.displayCount)）") { [weak self] in self?.showDisplays() }
        }
        add(pointerLocked ? "解除滑鼠鎖定" : "鎖定滑鼠（遊戲視角用）") { [weak self] in
            guard let self else { return }
            self.pointerLocked.toggle()
            self.toast(self.pointerLocked ? "滑鼠已鎖定（限外接滑鼠）" : "滑鼠已解除鎖定")
        }
        add("重設畫面縮放") { [weak self] in self?.zoom = 1; self?.pan = .zero; self?.applyZoom() }
        add("把 iPad 剪貼簿傳給主機") { [weak self] in
            if let text = UIPasteboard.general.string, !text.isEmpty { RRCCore.offerText(text); self?.toast("已傳送剪貼簿文字") }
        }
        add(showStats ? "隱藏連線狀態" : "顯示連線狀態") { [weak self] in
            guard let self else { return }
            self.showStats.toggle(); self.statsLabel.isHidden = !self.showStats
        }
        sheet.addAction(UIAlertAction(title: "中斷連線", style: .destructive) { [weak self] _ in self?.endSession() })
        sheet.addAction(UIAlertAction(title: "取消", style: .cancel))
        presentSheet(sheet)
    }

    private func presentSheet(_ sheet: UIAlertController) {
        sheet.popoverPresentationController?.sourceView = menuButton
        sheet.popoverPresentationController?.sourceRect = menuButton.bounds
        present(sheet, animated: true)
    }

    private func showQuickKeys() {
        let sheet = UIAlertController(title: "送出快速鍵", message: nil, preferredStyle: .actionSheet)
        for key in QuickKey.allCases {
            sheet.addAction(UIAlertAction(title: key.title, style: .default) { [weak self] _ in self?.sendQuick(key) })
        }
        sheet.addAction(UIAlertAction(title: "取消", style: .cancel))
        presentSheet(sheet)
    }

    private func showDisplays() {
        let sheet = UIAlertController(title: "切換主機螢幕", message: nil, preferredStyle: .actionSheet)
        for index in 0..<app.displayCount {
            sheet.addAction(UIAlertAction(title: "螢幕 \(index + 1)" + (index == app.display ? "（目前）" : ""), style: .default) { [weak self] _ in
                self?.switchDisplay(index)
            })
        }
        sheet.addAction(UIAlertAction(title: "取消", style: .cancel))
        presentSheet(sheet)
    }

    private func showSettings(_ controller: UIViewController) {
        suspendSession()
        keyboard.resignFirstResponder()
        let nav = SettingsNavigationController(rootViewController: controller)
        nav.onClosed = { [weak self] in
            DispatchQueue.main.async {
                self?.becomeFirstResponder()
                self?.resumeSession()
            }
        }
        nav.modalPresentationStyle = .formSheet
        present(nav, animated: true)
    }

    private func doAction(_ action: GestureAction) {
        switch action {
        case .right: click(2)
        case .middle: click(3)
        case .keyboard: keyboard.becomeFirstResponder()
        case .menu: showMenu()
        default: break
        }
    }

    // MARK: AppListener

    func appState(_ state: Int, reason: Int, text: String) {
        if state == RRCState.failed.rawValue || state == RRCState.closed.rawValue {
            let msg = state == RRCState.failed.rawValue ? text : "已中斷連線"
            let a = app
            suspendSession()
            // Dismiss the entire stream, including any settings sheet above it.
            presentingViewController?.dismiss(animated: true) { a.listener?.appToast(msg) }
        }
    }

    func appConfig() {
        zoom = 1; pan = .zero
        applyZoom()
        RRCCore.refresh()
        if app.displayCount > 1 { toast("主機螢幕 \(app.display + 1)/\(app.displayCount)（貓掌選單可切換）") }
    }

    func appCursor(x: Int, y: Int, visible: Bool) {
        if ProcessInfo.processInfo.systemUptime - lastLocalMove > 0.25 {
            cursorPos = CGPoint(x: x, y: y)
        }
        cursorVisible = visible
        placeCursor()
    }

    func appCursorImage(_ image: UIImage, hot: CGPoint) {
        cursorView.image = image
        cursorHot = hot
        placeCursor()
    }

    func appToast(_ text: String) { toast(text) }

    private func toast(_ text: String) {
        toastLabel.text = text
        UIView.animate(withDuration: 0.2) { self.toastLabel.alpha = 1 }
        NSObject.cancelPreviousPerformRequests(withTarget: self, selector: #selector(hideToast), object: nil)
        perform(#selector(hideToast), with: nil, afterDelay: 3.5)
    }

    @objc private func hideToast() { UIView.animate(withDuration: 0.3) { self.toastLabel.alpha = 0 } }

    private func updateStats() {
        guard showStats else { return }
        let s = RRCCore.stats().map { $0.doubleValue }
        statsLabel.text = String(format: " %.0f fps  %.1f Mbps  RTT %.1f ms  遺失 %.1f%%%@ ", s[0], s[1], s[2], s[3], s[4] > 0 ? "  中繼" : "")
        statsLabel.sizeToFit()
        statsLabel.frame.origin = CGPoint(x: 12 + view.safeAreaInsets.left, y: 12 + view.safeAreaInsets.top)
    }

    // MARK: coordinates

    private var baseVideoRect: CGRect {
        guard app.videoW > 0, app.videoH > 0 else { return surface.bounds }
        return AVMakeRect(aspectRatio: CGSize(width: app.videoW, height: app.videoH), insideRect: surface.bounds)
    }

    private var videoRect: CGRect {
        let r = baseVideoRect
        return CGRect(x: r.minX * zoom + pan.x, y: r.minY * zoom + pan.y, width: r.width * zoom, height: r.height * zoom)
    }

    private func applyZoom() {
        let r = baseVideoRect, bounds = surface.bounds
        func clamp(_ offset: CGFloat, _ origin: CGFloat, _ size: CGFloat, _ available: CGFloat) -> CGFloat {
            if size * zoom <= available { return (available - size * zoom) / 2 - origin * zoom }
            return min(-origin * zoom, max(available - (origin + size) * zoom, offset))
        }
        pan.x = clamp(pan.x, r.minX, r.width, bounds.width)
        pan.y = clamp(pan.y, r.minY, r.height, bounds.height)
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        video.frame = CGRect(x: pan.x, y: pan.y, width: bounds.width * zoom, height: bounds.height * zoom)
        CATransaction.commit()
        placeCursor()
    }

    private func zoomAt(_ focus: CGPoint, delta: CGPoint, factor: CGFloat) {
        guard factor.isFinite, factor > 0 else { return }
        let next = min(5, max(1, zoom * factor)), ratio = next / zoom
        // The previous centroid maps to the current centroid during a combined pinch and pan.
        pan.x = focus.x - (focus.x - delta.x - pan.x) * ratio
        pan.y = focus.y - (focus.y - delta.y - pan.y) * ratio
        zoom = next
        applyZoom()
    }

    private func sendCursor() {
        lastLocalMove = ProcessInfo.processInfo.systemUptime
        RRCCore.mouseAbsX(Int(cursorPos.x.rounded()), y: Int(cursorPos.y.rounded()))
        placeCursor()
    }

    private func sendAbs(_ p: CGPoint) {
        let r = videoRect
        cursorPos = CGPoint(x: min(65535, max(0, (p.x - r.minX) / max(1, r.width) * 65535)),
                            y: min(65535, max(0, (p.y - r.minY) / max(1, r.height) * 65535)))
        sendCursor()
    }

    private func moveCursorBy(_ delta: CGPoint) {
        let r = videoRect
        cursorPos.x = min(65535, max(0, cursorPos.x + delta.x * 1.5 / max(1, r.width) * 65535))
        cursorPos.y = min(65535, max(0, cursorPos.y + delta.y * 1.5 / max(1, r.height) * 65535))
        if zoom > 1 {
            let p = CGPoint(x: r.minX + cursorPos.x / 65535 * r.width, y: r.minY + cursorPos.y / 65535 * r.height)
            let mx = min(40, surface.bounds.width / 4), my = min(40, surface.bounds.height / 4)
            pan.x += min(max(p.x, mx), surface.bounds.width - mx) - p.x
            pan.y += min(max(p.y, my), surface.bounds.height - my) - p.y
            applyZoom()
        }
        sendCursor()
    }

    private func sendRel(_ d: CGPoint, scale: CGFloat) {
        relRemainder.x += d.x * scale
        relRemainder.y += d.y * scale
        let dx = Int(relRemainder.x.rounded(.towardZero)), dy = Int(relRemainder.y.rounded(.towardZero))
        if dx == 0 && dy == 0 { return }
        relRemainder.x -= CGFloat(dx)
        relRemainder.y -= CGFloat(dy)
        RRCCore.mouseRelX(dx, y: dy)
    }

    private func sendWheel(_ d: CGPoint) {
        wheelRemainder.x += d.x * 4
        wheelRemainder.y += d.y * 4
        let v = Int(wheelRemainder.y.rounded(.towardZero)), h = Int(wheelRemainder.x.rounded(.towardZero))
        if v == 0 && h == 0 { return }
        wheelRemainder.x -= CGFloat(h)
        wheelRemainder.y -= CGFloat(v)
        RRCCore.wheelVertical(v, horizontal: -h)
    }

    private func click(_ button: Int) {
        RRCCore.mouseButton(button, down: true)
        RRCCore.mouseButton(button, down: false)
    }

    private func placeCursor() {
        let show = cursorVisible && cursorView.image != nil && !pointerLocked && (app.touchpad || mouseActive)
        cursorView.isHidden = !show
        guard show, let img = cursorView.image else { return }
        let r = videoRect
        let k = app.videoW > 0 ? r.width / CGFloat(app.videoW) : 1
        let p = CGPoint(x: r.minX + cursorPos.x / 65535 * r.width, y: r.minY + cursorPos.y / 65535 * r.height)
        cursorView.frame = CGRect(x: p.x - cursorHot.x * k, y: p.y - cursorHot.y * k, width: img.size.width * k, height: img.size.height * k)
    }

    // MARK: touch gestures (finger)

    private func setupGestures() {
        finger.touchpad = { [weak self] in self?.app.touchpad ?? false }
        finger.absolute = { [weak self] in self?.sendAbs($0) }
        finger.move = { [weak self] in self?.moveCursorBy($0) }
        finger.button = { RRCCore.mouseButton(1, down: $0) }
        finger.action = { [weak self] in self?.doAction($0) }
        finger.transform = { [weak self] in self?.zoomAt($0, delta: $1, factor: $2) }
        finger.wheel = { [weak self] in self?.sendWheel($0) }
        finger.used = { [weak self] in
            self?.mouseActive = false
            self?.placeCursor()
        }
        surface.addGestureRecognizer(finger)
        let scroll = UIPanGestureRecognizer(target: self, action: #selector(onScroll(_:)))
        scroll.allowedScrollTypesMask = .all
        scroll.allowedTouchTypes = []
        surface.addGestureRecognizer(scroll)
        let hover = UIHoverGestureRecognizer(target: self, action: #selector(onHover(_:)))
        surface.addGestureRecognizer(hover)
    }

    @objc private func onScroll(_ g: UIPanGestureRecognizer) {
        let t = g.translation(in: surface)
        g.setTranslation(.zero, in: surface)
        sendWheel(CGPoint(x: t.x / 2, y: t.y / 2))
    }

    @objc private func onHover(_ g: UIHoverGestureRecognizer) {
        guard sessionActive, !pointerLocked else { return }
        if !mouseActive {
            mouseActive = true
            placeCursor()
        }
        sendAbs(g.location(in: surface))
    }

    // MARK: mouse / trackpad clicks (indirect pointer touches)

    override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent?) {
        for t in touches where t.type == .indirectPointer && sessionActive && !pointerLocked {
            let b = event?.buttonMask.contains(.secondary) == true ? 2 : 1
            pointerButtons[ObjectIdentifier(t)] = b
            mouseActive = true
            sendAbs(t.location(in: surface))
            RRCCore.mouseButton(b, down: true)
        }
        super.touchesBegan(touches, with: event)
    }

    override func touchesMoved(_ touches: Set<UITouch>, with event: UIEvent?) {
        for t in touches where t.type == .indirectPointer && pointerButtons[ObjectIdentifier(t)] != nil { sendAbs(t.location(in: surface)) }
        super.touchesMoved(touches, with: event)
    }

    override func touchesEnded(_ touches: Set<UITouch>, with event: UIEvent?) {
        releasePointer(touches)
        super.touchesEnded(touches, with: event)
    }

    override func touchesCancelled(_ touches: Set<UITouch>, with event: UIEvent?) {
        releasePointer(touches)
        super.touchesCancelled(touches, with: event)
    }

    private func releasePointer(_ touches: Set<UITouch>) {
        for t in touches {
            if let b = pointerButtons.removeValue(forKey: ObjectIdentifier(t)) { RRCCore.mouseButton(b, down: false) }
        }
    }

    // The iPad's own pointer is hidden over the video: the host's cursor is drawn instead.
    func pointerInteraction(_ interaction: UIPointerInteraction, styleFor region: UIPointerRegion) -> UIPointerStyle? { .hidden() }

    // MARK: locked mouse (relative) via GameController

    private func setupMice() {
        for m in GCMouse.mice() { attachMouse(m) }
        observe(.GCMouseDidConnect) { [weak self] n in
            if let m = n.object as? GCMouse { self?.attachMouse(m) }
        }
    }

    private func attachMouse(_ m: GCMouse) {
        m.handlerQueue = .main
        guard let input = m.mouseInput else { return }
        input.mouseMovedHandler = { [weak self] _, dx, dy in
            guard let self, self.sessionActive, self.pointerLocked else { return }
            self.sendRel(CGPoint(x: CGFloat(dx), y: CGFloat(-dy)), scale: 1)
        }
        let buttons: [(GCControllerButtonInput?, Int)] = [(input.leftButton, 1), (input.rightButton, 2), (input.middleButton, 3)]
        for (btn, n) in buttons {
            btn?.pressedChangedHandler = { [weak self] _, _, pressed in
                if self?.sessionActive == true && self?.pointerLocked == true { RRCCore.mouseButton(n, down: pressed) }
            }
        }
        input.scroll.valueChangedHandler = { [weak self] _, x, y in
            guard let self, self.sessionActive, self.pointerLocked else { return }
            RRCCore.wheelVertical(Int(y * 40), horizontal: Int(x * 40))
        }
    }

    // MARK: hardware keyboard

    override func pressesBegan(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
        if !handle(presses, down: true) { super.pressesBegan(presses, with: event) }
    }

    override func pressesEnded(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
        if !handle(presses, down: false) { super.pressesEnded(presses, with: event) }
    }

    override func pressesCancelled(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
        if !handle(presses, down: false) { super.pressesCancelled(presses, with: event) }
    }

    /// Raw keys to the host; true if every press was a keyboard key we know.
    @discardableResult
    func handle(_ presses: Set<UIPress>, down: Bool) -> Bool {
        guard sessionActive else { return false }
        var all = true
        for p in presses {
            guard let k = p.key, let c = KeyMap.code(hid: k.keyCode.rawValue) else {
                all = false
                continue
            }
            if down { heldKeys[c.scan] = c.ext } else { heldKeys.removeValue(forKey: c.scan) }
            RRCCore.key(c.scan, extended: c.ext, down: down)
        }
        return all
    }

    // MARK: game controllers -> XInput layout

    private func setupControllers() {
        for c in GCController.controllers() { attachPad(c) }
        observe(.GCControllerDidConnect) { [weak self] n in
            if let c = n.object as? GCController { self?.attachPad(c) }
        }
        observe(.GCControllerDidDisconnect) { [weak self] n in
            guard let self, let c = n.object as? GCController, let i = self.pads.removeValue(forKey: ObjectIdentifier(c)) else { return }
            RRCCore.gamepadAttach(i, attached: false)
            self.toast("手把 \(i + 1) 已移除")
        }
    }

    private func attachPad(_ c: GCController) {
        c.handlerQueue = .main
        guard let g = c.extendedGamepad, pads[ObjectIdentifier(c)] == nil else { return }
        let used = Set(pads.values)
        guard let idx = (0..<4).first(where: { !used.contains($0) }) else { return }
        pads[ObjectIdentifier(c)] = idx
        if sessionActive { RRCCore.gamepadAttach(idx, attached: true) }
        g.valueChangedHandler = { [weak self] gp, _ in self?.sendPad(gp, idx) }
        toast("已連接手把 \(idx + 1)（主機上會出現一支 Xbox 手把）")
    }

    private func sendAllPads() {
        guard sessionActive else { return }
        for c in GCController.controllers() {
            if let i = pads[ObjectIdentifier(c)], let g = c.extendedGamepad { sendPad(g, i) }
        }
    }

    private func sendPad(_ g: GCExtendedGamepad, _ idx: Int) {
        guard sessionActive else { return }
        var b = 0
        func bit(_ on: Bool?, _ v: Int) { if on == true { b |= v } }
        bit(g.dpad.up.isPressed, 0x0001)
        bit(g.dpad.down.isPressed, 0x0002)
        bit(g.dpad.left.isPressed, 0x0004)
        bit(g.dpad.right.isPressed, 0x0008)
        bit(g.buttonMenu.isPressed, 0x0010)
        bit(g.buttonOptions?.isPressed, 0x0020)
        bit(g.leftThumbstickButton?.isPressed, 0x0040)
        bit(g.rightThumbstickButton?.isPressed, 0x0080)
        bit(g.leftShoulder.isPressed, 0x0100)
        bit(g.rightShoulder.isPressed, 0x0200)
        bit(g.buttonHome?.isPressed, 0x0400)
        bit(g.buttonA.isPressed, 0x1000)
        bit(g.buttonB.isPressed, 0x2000)
        bit(g.buttonX.isPressed, 0x4000)
        bit(g.buttonY.isPressed, 0x8000)
        func axis(_ v: Float) -> Int { Int(max(-32768, min(32767, (v * 32767).rounded()))) }
        RRCCore.gamepad(idx, buttons: b, lt: Int(g.leftTrigger.value * 255), rt: Int(g.rightTrigger.value * 255),
                        lx: axis(g.leftThumbstick.xAxis.value), ly: axis(g.leftThumbstick.yAxis.value),
                        rx: axis(g.rightThumbstick.xAxis.value), ry: axis(g.rightThumbstick.yAxis.value))
    }
}

/// A view whose layer is the video sink.
final class VideoView: UIView {
    override class var layerClass: AnyClass { AVSampleBufferDisplayLayer.self }
    var displayLayer: AVSampleBufferDisplayLayer { layer as! AVSampleBufferDisplayLayer }
}

/// Invisible text input: the soft keyboard types into the host (text, Enter, Backspace).
final class KeyboardProxy: UIView, UIKeyInput {
    override var canBecomeFirstResponder: Bool { true }
    var hasText: Bool { true }
    var autocorrectionType: UITextAutocorrectionType = .no
    var autocapitalizationType: UITextAutocapitalizationType = .none
    var spellCheckingType: UITextSpellCheckingType = .no
    var smartQuotesType: UITextSmartQuotesType = .no
    var smartDashesType: UITextSmartDashesType = .no
    var keyboardType: UIKeyboardType = .asciiCapable

    func insertText(_ text: String) {
        if text == "\n" {
            RRCCore.key(0x1C, extended: false, down: true)
            RRCCore.key(0x1C, extended: false, down: false)
        } else {
            RRCCore.text(text)
        }
    }

    func deleteBackward() {
        RRCCore.key(0x0E, extended: false, down: true)
        RRCCore.key(0x0E, extended: false, down: false)
    }

    // A hardware keyboard keeps sending raw keys while the soft keyboard is up.
    override func pressesBegan(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
        if let vc = next(StreamViewController.self), vc.handle(presses, down: true) { return }
        super.pressesBegan(presses, with: event)
    }

    override func pressesEnded(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
        if let vc = next(StreamViewController.self), vc.handle(presses, down: false) { return }
        super.pressesEnded(presses, with: event)
    }

    private func next<T>(_ type: T.Type) -> T? {
        var r: UIResponder? = self.next
        while let x = r {
            if let t = x as? T { return t }
            r = x.next
        }
        return nil
    }
}
