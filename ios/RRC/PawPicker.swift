import UIKit

/// Key combinations iPadOS keeps for itself or a finger cannot type.
enum QuickKey: Int, CaseIterable {
    case altTab, win, esc, ctrlAltDel, taskManager
    var title: String { ["Alt+Tab", "Win", "Esc", "Ctrl+Alt+Del", "工作管理員"][rawValue] }

    func send() {
        func hold(_ keys: [(Int, Bool)]) {
            for k in keys { RRCCore.key(k.0, extended: k.1, down: true) }
            for k in keys.reversed() { RRCCore.key(k.0, extended: k.1, down: false) }
        }
        switch self {
        case .altTab: hold([(0x38, false), (0x0F, false)])
        case .win: hold([(0x5B, true)])
        case .esc: hold([(0x01, false)])
        case .ctrlAltDel: RRCCore.ctrlAltDel()  // only the host's system service can press this one
        case .taskManager: hold([(0x1D, false), (0x2A, false), (0x01, false)])  // Ctrl+Shift+Esc
        }
    }
}

/// Hold the paw and slide onto a bubble (same as Android). Down the column: close, then the host's screens (when it has
/// more than one). Across, toward the middle of the screen: quick key combinations.
final class PawPicker {
    enum Choice: Equatable { case close, screen(Int), key(QuickKey) }
    private var bubbles: [(view: UILabel, choice: Choice)] = []
    private var hovered = -1
    private let current: Int
    private let tick = UISelectionFeedbackGenerator()
    private let pink = UIColor(red: 1, green: 0.70, blue: 0.78, alpha: 1)

    init(in root: UIView, paw: CGRect, screens: Int, current: Int) {
        self.current = current
        let area = root.bounds.inset(by: root.safeAreaInsets)
        let gap: CGFloat = 8, size: CGFloat = 50, height: CGFloat = 44

        var column: [(String, Choice)] = [("✕", .close)]
        if screens > 1 { column += (0..<screens).map { ("\($0 + 1)", .screen($0)) } }
        // Below the paw; above it when the paw sits near the bottom edge.
        let need = CGFloat(column.count) * (size + gap)
        var y = paw.maxY + gap
        if y + need > area.maxY { y = max(area.minY, paw.minY - need) }
        let x = min(max(area.minX, paw.midX - size / 2), area.maxX - size)
        for (text, choice) in column {
            add(root, text, choice, CGRect(x: x, y: y, width: size, height: size), font: 20)
            y += size + gap
        }

        // The key row, level with the paw; the first one always sits next to it.
        let toRight = paw.midX < root.bounds.midX
        var edge = toRight ? paw.maxX + gap : paw.minX - gap
        for key in QuickKey.allCases {
            let font = UIFont.boldSystemFont(ofSize: 15)
            let width = ceil((key.title as NSString).size(withAttributes: [.font: font]).width) + 28
            add(root, key.title, .key(key), CGRect(x: toRight ? edge : edge - width, y: paw.midY - height / 2, width: width, height: height), font: 15)
            edge += toRight ? width + gap : -(width + gap)
        }
        style()
        tick.prepare()
    }

    private func add(_ root: UIView, _ text: String, _ choice: Choice, _ frame: CGRect, font: CGFloat) {
        let label = UILabel(frame: frame)
        label.text = text
        label.font = .boldSystemFont(ofSize: font)
        label.textAlignment = .center
        label.layer.cornerRadius = frame.height / 2
        label.clipsToBounds = true
        root.addSubview(label)
        bubbles.append((view: label, choice: choice))
    }

    private func style() {
        for (i, b) in bubbles.enumerated() {
            let hover = i == hovered, isCurrent = b.choice == .screen(current)
            if b.choice == .close {
                b.view.backgroundColor = hover ? .systemRed : UIColor(red: 0.38, green: 0.13, blue: 0.19, alpha: 0.85)
            } else {
                b.view.backgroundColor = hover ? pink : UIColor(red: 0.17, green: 0.20, blue: 0.28, alpha: 0.85)
            }
            b.view.textColor = hover ? .black : .white
            b.view.layer.borderWidth = isCurrent ? 3 : 1
            b.view.layer.borderColor = (isCurrent ? pink : UIColor.white.withAlphaComponent(0.4)).cgColor
            b.view.transform = hover ? CGAffineTransform(scaleX: 1.15, y: 1.15) : .identity
        }
    }

    private func index(at p: CGPoint) -> Int {
        bubbles.firstIndex { $0.view.frame.insetBy(dx: -4, dy: -8).contains(p) } ?? -1
    }

    func hover(_ p: CGPoint) {
        let i = index(at: p)
        guard i != hovered else { return }
        hovered = i
        if i >= 0 { tick.selectionChanged() }
        style()
    }

    /// What the finger was lifted on (nil: nothing); the bubbles go away.
    func finish(_ p: CGPoint?) -> Choice? {
        let i = p.map { index(at: $0) } ?? -1
        let choice = i >= 0 ? bubbles[i].choice : nil
        for b in bubbles { b.view.removeFromSuperview() }
        bubbles.removeAll()
        return choice
    }
}
