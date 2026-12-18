import UIKit
import UIKit.UIGestureRecognizerSubclass

/// One recognizer owns the whole finger sequence, so lifting fingers after a pinch cannot produce a click.
/// Only a locked physical mouse uses relative protocol messages; finger deltas update a bounded local cursor.
final class FingerInput: UIGestureRecognizer {
    var touchpad: () -> Bool = { false }
    var absolute: (CGPoint) -> Void = { _ in }
    var move: (CGPoint) -> Void = { _ in }
    var button: (Bool) -> Void = { _ in }
    var action: (GestureAction) -> Void = { _ in }
    var transform: (CGPoint, CGPoint, CGFloat) -> Void = { _, _, _ in }
    var wheel: (CGPoint) -> Void = { _ in }
    var used: () -> Void = {}

    private var points: [ObjectIdentifier: CGPoint] = [:]
    private var start = CGPoint.zero, last = CGPoint.zero, multiStart = CGPoint.zero, multiLast = CGPoint.zero
    private var startSpread: CGFloat = 0, lastSpread: CGFloat = 0
    private var maximum = 0, moved = false, multiMoved = false, held = false, longDone = false
    private var beganAt: TimeInterval = 0, lastTapAt: TimeInterval = -1
    private var longTask: DispatchWorkItem?

    override init(target: Any?, action: Selector?) {
        super.init(target: target, action: action)
        allowedTouchTypes = [NSNumber(value: UITouch.TouchType.direct.rawValue)]
        cancelsTouchesInView = true
    }
    required init?(coder: NSCoder) { fatalError("init(coder:) has not been implemented") }

    private func point(_ t: UITouch) -> CGPoint { t.location(in: view) }
    private var centre: CGPoint {
        guard !points.isEmpty else { return .zero }
        return CGPoint(x: points.values.reduce(0) { $0 + $1.x } / CGFloat(points.count),
                       y: points.values.reduce(0) { $0 + $1.y } / CGFloat(points.count))
    }
    private var spread: CGFloat {
        let c = centre
        return points.isEmpty ? 0 : points.values.reduce(0) { $0 + hypot($1.x - c.x, $1.y - c.y) } / CGFloat(points.count)
    }
    private func press(_ down: Bool) { if held != down { held = down; button(down) } }
    private func cancelLong() { longTask?.cancel(); longTask = nil }

    override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent) {
        used()
        let first = points.isEmpty
        if first { beganAt = event.timestamp; state = .began }
        for t in touches { points[ObjectIdentifier(t)] = point(t) }
        maximum = max(maximum, points.count)
        if maximum == 1 && first {
            start = centre; last = start; beganAt = event.timestamp
            if touchpad() && beganAt - lastTapAt < 0.26 {
                press(true)
            } else {
                let task = DispatchWorkItem { [weak self] in
                    guard let self, self.maximum == 1, !self.moved, !self.held,
                          !self.points.isEmpty, StreamGesture.long.action != .none else { return }
                    self.longDone = true
                    if !self.touchpad() { self.absolute(self.start) }
                    self.action(StreamGesture.long.action)
                }
                longTask = task
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.45, execute: task)
            }
        } else {
            cancelLong(); press(false)
            multiStart = centre; multiLast = multiStart
            startSpread = spread; lastSpread = startSpread
        }
    }

    override func touchesMoved(_ touches: Set<UITouch>, with event: UIEvent) {
        for t in touches { points[ObjectIdentifier(t)] = point(t) }
        state = .changed
        if points.count >= 2 {
            let c = centre, s = spread
            if hypot(c.x - multiStart.x, c.y - multiStart.y) > 8 || abs(s - startSpread) > 8 { multiMoved = true }
            if multiMoved {
                switch (points.count == 2 ? StreamGesture.two : .three).action {
                case .zoom:
                    transform(c, CGPoint(x: c.x - multiLast.x, y: c.y - multiLast.y), lastSpread > 0 ? s / lastSpread : 1)
                case .scroll: wheel(CGPoint(x: c.x - multiLast.x, y: c.y - multiLast.y))
                default: break
                }
            }
            multiLast = c; lastSpread = s
            return
        }
        guard maximum == 1, let p = points.values.first else { return }
        if hypot(p.x - start.x, p.y - start.y) > 8 { moved = true; cancelLong() }
        if touchpad() {
            move(CGPoint(x: p.x - last.x, y: p.y - last.y))
        } else if !longDone && moved {
            if !held { absolute(start); press(true) }
            absolute(p)
        }
        last = p
    }

    override func touchesEnded(_ touches: Set<UITouch>, with event: UIEvent) {
        let final = touches.first.map { point($0) } ?? last
        for t in touches { points.removeValue(forKey: ObjectIdentifier(t)) }
        cancelLong()
        if !points.isEmpty { multiLast = centre; lastSpread = spread; return }
        let elapsed = event.timestamp - beganAt
        if held {
            if !touchpad() { absolute(final) }
            press(false)
        } else if maximum >= 2 && !multiMoved && elapsed < 0.4 {
            if !touchpad() { absolute(multiStart) }
            action((maximum == 2 ? StreamGesture.tap2 : .tap3).action)
        } else if maximum == 1 && !longDone && (!touchpad() || (!moved && elapsed < 0.25)) {
            if !touchpad() { absolute(start) }
            button(true); button(false)
            if touchpad() { lastTapAt = event.timestamp }
        }
        state = .ended
    }

    override func touchesCancelled(_ touches: Set<UITouch>, with event: UIEvent) { cancelInput() }
    func cancelInput() {
        cancelLong(); press(false); points.removeAll(); lastTapAt = -1
        if state == .began || state == .changed { state = .cancelled }
    }
    override func reset() {
        super.reset()
        cancelLong(); press(false); points.removeAll()
        maximum = 0; moved = false; multiMoved = false; longDone = false
    }
}
