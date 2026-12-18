import UIKit

struct StreamQuality: Codable {
    var fps = 0, resolution = 0, mode = 1, codec = 0
    var maxMbps = 50, minMbps = 10
    var fixed = false, audio = true
    static let rates = [0, 30, 60, 90, 120]
    static let resolutions = ["跟隨 iPad 螢幕", "主機原始解析度", "3840 × 2160", "2560 × 1440", "1920 × 1080", "1280 × 720"]
    static let modes = ["低延遲", "平衡", "高畫質"]
    static let codecs = ["自動（優先 HEVC）", "H.264", "HEVC (H.265)"]

    mutating func validate() {
        if !Self.rates.contains(fps) { fps = 0 }
        resolution = min(max(0, resolution), Self.resolutions.count - 1)
        mode = min(max(0, mode), 2)
        codec = min(max(0, codec), 2)
        maxMbps = min(max(2, maxMbps), 1000)
        minMbps = min(max(0, minMbps), maxMbps)
    }

    func apply() {
        var q = self
        q.validate()
        let px = UIScreen.main.nativeBounds.size
        let sizes = [(Int(max(px.width, px.height)), Int(min(px.width, px.height))),
                     (0, 0), (3840, 2160), (2560, 1440), (1920, 1080), (1280, 720)]
        let size = sizes[q.resolution]
        let rate = q.fps == 0 ? min(120, max(30, UIScreen.main.maximumFramesPerSecond)) : q.fps
        RRCCore.setQualityWidth(size.0, height: size.1, fps: rate, maxKbps: q.maxMbps * 1000,
                               minKbps: q.minMbps * 1000, mode: q.mode, codec: q.codec,
                               flags: (q.fixed ? 1 : 0) | (q.audio ? 0 : 4))
    }
}

enum GestureAction: Int, Codable, CaseIterable {
    case none, right, middle, keyboard, menu, zoom, scroll
    var title: String { ["不做任何事", "右鍵", "中鍵", "顯示鍵盤", "開啟選單", "縮放／移動畫面", "滾輪捲動"][rawValue] }
}

enum StreamGesture: Int, CaseIterable {
    case tap2, tap3, long, two, three
    var title: String { ["雙指點一下", "三指點一下", "長按", "雙指捏合／拖曳", "三指滑動"][rawValue] }
    var choices: [GestureAction] {
        switch self {
        case .tap2, .long: return [.right, .middle, .keyboard, .menu, .none]
        case .tap3: return [.keyboard, .right, .middle, .menu, .none]
        case .two: return [.zoom, .scroll, .none]
        case .three: return [.scroll, .zoom, .none]
        }
    }
    var action: GestureAction {
        get {
            guard let raw = UserDefaults.standard.object(forKey: "gesture_\(rawValue)") as? Int,
                  let action = GestureAction(rawValue: raw), choices.contains(action) else { return choices[0] }
            return action
        }
        nonmutating set { if choices.contains(newValue) { UserDefaults.standard.set(newValue.rawValue, forKey: "gesture_\(rawValue)") } }
    }
}

/// Settings are usable before connecting and while streaming. Saving sends MSG_SET_QUALITY immediately.
final class QualityViewController: UITableViewController {
    private var quality = App.shared.quality
    private let maximum = UITextField(), minimum = UITextField()
    private let fixed = UISwitch(), audio = UISwitch()
    var onApplied: (() -> Void)?

    init() { super.init(style: .insetGrouped) }
    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "畫質、流量與聲音"
        navigationItem.leftBarButtonItem = UIBarButtonItem(title: "取消", style: .plain, target: self, action: #selector(cancel))
        navigationItem.rightBarButtonItem = UIBarButtonItem(title: "套用", style: .done, target: self, action: #selector(save))
        for (field, value) in [(maximum, quality.maxMbps), (minimum, quality.minMbps)] {
            field.keyboardType = .numberPad
            field.text = String(value)
            field.textAlignment = .right
            field.frame.size = CGSize(width: 90, height: 36)
        }
        fixed.isOn = quality.fixed
        audio.isOn = quality.audio
    }

    override func numberOfSections(in tableView: UITableView) -> Int { 2 }
    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int { 4 }
    override func tableView(_ tableView: UITableView, titleForHeaderInSection section: Int) -> String? {
        section == 0 ? "影像" : "流量與聲音"
    }
    override func tableView(_ tableView: UITableView, titleForFooterInSection section: Int) -> String? {
        section == 1 ? "流量單位為 Mbps；最低流量不會超過上限。固定流量在網路不穩時可能卡頓。" : nil
    }
    override func tableView(_ tableView: UITableView, cellForRowAt ip: IndexPath) -> UITableViewCell {
        let c = UITableViewCell(style: .value1, reuseIdentifier: nil)
        if ip.section == 0 {
            c.textLabel?.text = ["每秒畫格（FPS）", "解析度上限", "畫質模式", "影像編碼"][ip.row]
            c.detailTextLabel?.text = [quality.fps == 0 ? "跟隨 iPad" : String(quality.fps),
                                       StreamQuality.resolutions[quality.resolution], StreamQuality.modes[quality.mode], StreamQuality.codecs[quality.codec]][ip.row]
            c.accessoryType = .disclosureIndicator
        } else {
            c.textLabel?.text = ["流量上限", "最低流量", "固定流量", "播放電腦聲音"][ip.row]
            c.accessoryView = ([maximum, minimum, fixed, audio] as [UIView])[ip.row]
            c.selectionStyle = .none
        }
        return c
    }
    override func tableView(_ tableView: UITableView, didSelectRowAt ip: IndexPath) {
        tableView.deselectRow(at: ip, animated: true)
        guard ip.section == 0 else { return }
        let names = [["跟隨 iPad", "30", "60", "90", "120"], StreamQuality.resolutions, StreamQuality.modes, StreamQuality.codecs][ip.row]
        let selected = [StreamQuality.rates.firstIndex(of: quality.fps) ?? 0, quality.resolution, quality.mode, quality.codec][ip.row]
        let choices = ChoiceViewController(title: tableView.cellForRow(at: ip)?.textLabel?.text ?? "", names: names, selected: selected) { [weak self] index in
            guard let self else { return }
            switch ip.row {
            case 0: self.quality.fps = StreamQuality.rates[index]
            case 1: self.quality.resolution = index
            case 2: self.quality.mode = index
            default: self.quality.codec = index
            }
            self.tableView.reloadData()
        }
        navigationController?.pushViewController(choices, animated: true)
    }
    @objc private func cancel() { dismiss(animated: true) }
    @objc private func save() {
        quality.maxMbps = Int(maximum.text ?? "") ?? quality.maxMbps
        quality.minMbps = Int(minimum.text ?? "") ?? quality.minMbps
        quality.fixed = fixed.isOn
        quality.audio = audio.isOn
        quality.validate()
        App.shared.quality = quality
        quality.apply()
        dismiss(animated: true, completion: onApplied)
    }
}

final class ChoiceViewController: UITableViewController {
    private let names: [String], selected: Int, choose: (Int) -> Void
    init(title: String, names: [String], selected: Int, choose: @escaping (Int) -> Void) {
        self.names = names; self.selected = selected; self.choose = choose
        super.init(style: .insetGrouped)
        self.title = title
    }
    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }
    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int { names.count }
    override func tableView(_ tableView: UITableView, cellForRowAt ip: IndexPath) -> UITableViewCell {
        let c = UITableViewCell(style: .default, reuseIdentifier: nil)
        c.textLabel?.text = names[ip.row]
        c.accessoryType = ip.row == selected ? .checkmark : .none
        return c
    }
    override func tableView(_ tableView: UITableView, didSelectRowAt ip: IndexPath) {
        choose(ip.row)
        navigationController?.popViewController(animated: true)
    }
}

final class GestureSettingsViewController: UITableViewController {
    init() { super.init(style: .insetGrouped); title = "手勢設定" }
    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }
    override func viewDidLoad() {
        super.viewDidLoad()
        navigationItem.rightBarButtonItem = UIBarButtonItem(title: "完成", style: .done, target: self, action: #selector(done))
    }
    @objc private func done() { dismiss(animated: true) }
    override func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int { StreamGesture.allCases.count }
    override func tableView(_ tableView: UITableView, cellForRowAt ip: IndexPath) -> UITableViewCell {
        let gesture = StreamGesture.allCases[ip.row]
        let c = UITableViewCell(style: .value1, reuseIdentifier: nil)
        c.textLabel?.text = gesture.title
        c.detailTextLabel?.text = gesture.action.title
        c.accessoryType = .disclosureIndicator
        return c
    }
    override func tableView(_ tableView: UITableView, didSelectRowAt ip: IndexPath) {
        let gesture = StreamGesture.allCases[ip.row]
        let choices = ChoiceViewController(title: gesture.title, names: gesture.choices.map { $0.title },
                                           selected: gesture.choices.firstIndex(of: gesture.action) ?? 0) { [weak self] index in
            gesture.action = gesture.choices[index]
            self?.tableView.reloadData()
        }
        navigationController?.pushViewController(choices, animated: true)
    }
}

final class SettingsNavigationController: UINavigationController {
    var onClosed: (() -> Void)?
    override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        onClosed?()
    }
}
