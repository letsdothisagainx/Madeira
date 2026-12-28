#!/usr/bin/env python3
"""Replay iPhone raw mouse routing through the installed and current Swift methods.

The adapters supply foreground/typing state, hover, a fixed clock, and an
in-memory Wine event sink. They cannot assert iOS system pointer confinement.
"""
from pathlib import Path
import hashlib
import os
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
PATH = 'app/Madeira/HardwareInput.swift'
BASE = 'd8547c719396ddf7c50cd3eaae30e03572affe85'
SHA256 = 'a52c4e14224328e9d6559199d612e34bb1e217994df16f2dc7516abeaad5adb6'


def production(source, baseline):
    pure = source.split('// MARK: - Pure input mapping', 1)[1].split('// MARK: - Device glue', 1)[0]
    methods = [
        'refreshFocus', 'evaluateFocus', 'updateRoute', 'updateAutoLock',
        'pointerHovered', 'moved', 'postMotion', 'postRelative', 'firstGCDelta',
        'syncKeys', 'buttonChanged', 'resolvePendingButton', 'syncButtons',
        'togglePointerLock', 'setPointerLocked', 'directCursorChanged',
    ]
    declarations = ['func ' + name + '(' for name in methods]
    declarations += ['var cursorShownForRoute: Bool {', 'func key(_ code: GCKeyCode']
    if not baseline:
        declarations += ['func phoneMouseCapture(', 'var canCapturePointer: Bool {']
    parts = []
    for declaration in declarations:
        assert source.count(declaration) == 1, declaration
        start = source.index(declaration)
        end = source.index('\n    }', start) + len('\n    }')
        parts.append(source[start:end])
    lock = next(s.strip() for s in source.splitlines() if 'static var pointerLockAvailable:' in s)
    if not baseline:
        parts.append(next(s.strip() for s in source.splitlines() if 'static var phoneRouting:' in s))
    return pure + '\n' + SHELL + lock + '\n' + '\n'.join(parts) + '\n}\n'


SHELL = r"""
#if canImport(CoreGraphics)
import CoreGraphics
#endif
typealias CFTimeInterval = Double
enum Clock { static var now = 100.0 }
func CACurrentMediaTime() -> Double { Clock.now }
struct UIView {}
struct UIDevice {
    enum Kind { case phone }
    static let current = UIDevice()
    let userInterfaceIdiom = Kind.phone
}
struct Cursor { var reports: UInt32 = 0, shown: UInt32 = 1, image_serial: UInt32 = 0 }
var cursor = Cursor()
func winios_direct_cursor_get(_ state: inout Cursor) { state = cursor }
enum PointerLock { static func refresh() {} }
struct DirectCursorOverlay {
    static let shared = DirectCursorOverlay()
    func loadImage() {}
}
struct DispatchQueue {
    static let main = DispatchQueue()
    func async(execute: () -> Void) { execute() }
    func asyncAfter(deadline: DispatchTime, execute: () -> Void) {
        fatalError("raw captured clicks must not wait for a corresponding touch")
    }
}
struct GCKeyCode { let rawValue: Int }
class LibraryKeyInput {}
enum FirstResponder { static var current: AnyObject? }
enum MetalBackedView { static var keyboardTarget: AnyObject? }
struct CS2VACMarkers {
    enum Kind { case pointer, keyboard }
    static let shared = CS2VACMarkers()
    func noteInput(_ kind: Kind) {}
}
enum InputSettings {
    final class Settings { var relative = false; var sensMouse = 1.0 }
    static let shared = Settings()
}
var flags = [UInt32](), postedKeys = [Int32]()
var deltaX = 0, deltaY = 0
func winios_input_context(_ reason: Int, _ state: Int) {}
func winios_input_generation() -> UInt64 { 1 }
func winios_post_key(_ key: Int32, _ state: Int) { postedKeys.append(key) }
func winios_pointer(_ x: Int32, _ y: Int32, _ event: UInt32, _ data: UInt32) {
    flags.append(event)
    deltaX += Int(x)
    deltaY += Int(y)
}
final class HardwareInput {
    static let enabled = true, focusEnabled = true, absoluteEnabled = true
    static let lockEnabled = true, mouseRoutingEnabled = true
    static let desktopMode = false, directCursorEnabled = true, moveFlag: UInt32 = 1
    static var autoLockEnabled = true
    enum MousePath: String { case none, gcmouse, uikit }
    var mousePath: MousePath = .none
    var appActive = true, onscreen = true, typing = false, mouseConnected = true
    var baseFocused = true, keyboardFocused = true, mouseFocused = true
    var refreshing = false, refreshAgain = false, diagnostics = false
    var hoverSeen = false, pointerOver = false, clickFocus = ClickFocus()
    var pointerLocked = false, lockedByUs = false, autoLockSuppressed = false
    var cursorState = Cursor(), cursorHiddenSince = 0.0, lastReportAt = 0.0
    var directCursorLive = true, phoneLockNoted = false, assistiveTouchHint = false
    var phoneCaptureReports = 0
    var motionLock = NSLock(), carry = MotionCarry(), wheel = WheelAccumulator()
    var lastGCDeltaAt = 0.0, tickDX = 0.0, tickDY = 0.0, tickKeys = 0
    var gcDeltaLive = false, gcDeltaSeen = false, mouseInUseMirror = false
    var desktopCursorSynced = false, lastAbsolute: (x: Int32, y: Int32)?
    var currentRoute = PointerRoute.relative, route = PointerRoute.relative
    var gameButtons = Set<MouseButton>(), gcButtonsSeen = Set<MouseButton>()
    var pendingButtons = [MouseButton: (at: Double, released: Bool)]()
    var gcButtonSeen = false, buttonRouteTraceCount = 0, buttonsPosted = HeldEdges<MouseButton>()
    var keyQueueGeneration: UInt64 = 1, buttonQueueGeneration: UInt64 = 1
    var keys = FocusGate<Int32>(), deferredCommands = Set<Int32>(), keysPosted = HeldEdges<Int32>()
    func computeBaseFocus() -> Bool { appActive && onscreen }
    func typingElsewhere() -> Bool { typing }
    func announcePath(_ path: MousePath) { mousePath = path }
    func postAbsolute(_ point: CGPoint, in view: UIView) { flags.append(0x8001) }
    func followDesktopCursor(_ dx: Int32, _ dy: Int32, sync: Bool) { fatalError("desktop") }
    func logRaw(_ path: String, _ x: Double, _ y: Double) {}
    func noteDelivery(_ time: Double) {}
    func log(_ message: String) {}
    func setMouseInUse(_ active: Bool) {}
    func updateButtonPolling(active: Bool) {}
    func installTouchObserver() {}
    func updateFocusTimer() {}
    func renderCursor() {}
    func updateTracking() {}
    func cancelPaste() {}
    func pasteClipboard() {}
    func bumpTicker() {}
    func startTicker() {}
"""

TESTS = r"""
func hover(_ h: HardwareInput, _ inside: Bool) {
    h.pointerHovered(at: CGPoint(x: 0, y: 0), in: UIView(), inside: inside)
}
func chord(_ h: HardwareInput) {
    let codes = [0xe0, 0xe2, 0x13] // Left Ctrl, Left Alt, P
    for code in codes { h.key(GCKeyCode(rawValue: code), true) }
    for code in codes.reversed() { h.key(GCKeyCode(rawValue: code), false) }
}
func reset(relative: Bool, hidden: Bool) -> HardwareInput {
    let h = HardwareInput()
    InputSettings.shared.relative = relative
    cursor = Cursor(reports: 1, shown: hidden ? 0 : 1)
    hover(h, true)
    h.directCursorChanged()
    h.moved(1, 1) // first real delta establishes the raw path
    Clock.now += 1
    h.refreshFocus("poll")
    flags = []; deltaX = 0; deltaY = 0
    return h
}

// End hover with the app active. Keep moving past multiple screen widths
// without further position reports or visibility changes from Wine.
for explicit in [true, false] {
    let h = reset(relative: explicit, hidden: !explicit)
    assert(h.currentRoute == .relative && h.mousePath == .gcmouse)
    hover(h, false)
    for _ in 0..<64 {
        h.moved(160, -2) // first packet precedes the next focus poll
        Clock.now += 0.25
        h.refreshFocus("poll")
    }
#if INSTALLED
    assert(!h.pointerLocked && h.currentRoute == .blocked && flags.isEmpty)
    print("PASS d8547c71 reproduces lost raw movement after hover exit, explicit=\(explicit), moves=0/64")
#else
    assert(h.pointerLocked && h.currentRoute == .relative)
    assert(flags == Array(repeating: 1, count: 64) && deltaX == 10240 && deltaY == 128)
    hover(h, true)
    h.buttonChanged(.left, true, at: Clock.now)
    hover(h, false)
    h.moved(8, -1)
    h.buttonChanged(.left, false, at: Clock.now)
    h.moved(8, -1)
    h.buttonChanged(.right, true, at: Clock.now)
    h.buttonChanged(.right, false, at: Clock.now)
    assert(flags.dropFirst(64).elementsEqual([2, 1, 4, 1, 8, 16]) && h.pointerLocked)
    assert(deltaX == 10256 && deltaY == 130)
    print("PASS iPhone capture continued across hover loss, re-entry and click, explicit=\(explicit), moves=64/64")
#endif
}
#if !INSTALLED
// Real foreground loss must still release held inputs. The host supplies
// computeBaseFocus and typingElsewhere results instead of UIKit responders.
for loss in 0..<3 {
    let h = reset(relative: true, hidden: false)
    hover(h, false)
    h.buttonChanged(.right, true, at: Clock.now)
    switch loss {
    case 0: h.onscreen = false
    case 1: h.appActive = false
    default: h.typing = true
    }
    h.refreshFocus("poll")
    h.moved(15, 3)
    h.buttonChanged(.right, false, at: Clock.now)
    assert(!h.pointerLocked && h.currentRoute == .blocked)
    assert(flags == [8, 16])
    // Return with the system pointer still outside the game, without a new hover.
    h.onscreen = true
    h.appActive = true
    h.typing = false
    h.refreshFocus("return")
    h.moved(3, -4)
    assert(h.pointerLocked && h.currentRoute == .relative)
    assert(flags == [8, 16, 1] && deltaX == 3 && deltaY == 4)
}
// A late hover exit must also permit capture on a subsequent hidden report.
let edge = reset(relative: false, hidden: false)
hover(edge, false)
assert(edge.currentRoute == .blocked)
cursor.shown = 0
edge.directCursorChanged()
edge.moved(10, 1)
assert(edge.pointerLocked && flags == [1] && deltaX == 10 && deltaY == -1)
let explicitMode = reset(relative: true, hidden: true)
cursor.shown = 1
explicitMode.directCursorChanged()
hover(explicitMode, false)
assert(explicitMode.pointerLocked && explicitMode.currentRoute == .relative)
InputSettings.shared.relative = false
explicitMode.refreshFocus("mode changed")
assert(!explicitMode.pointerLocked && explicitMode.currentRoute == .blocked)
let automatic = reset(relative: false, hidden: true)
cursor.shown = 1
automatic.directCursorChanged()
assert(!automatic.pointerLocked && automatic.currentRoute == .absolute)
hover(automatic, false)
assert(automatic.currentRoute == .blocked)
let manual = reset(relative: true, hidden: false)
chord(manual)
manual.refreshFocus("poll")
assert(!manual.pointerLocked && !postedKeys.contains(0x50))
chord(manual)
assert(manual.pointerLocked && !postedKeys.contains(0x50))
manual.mouseConnected = false
manual.refreshFocus("disconnect")
assert(!manual.pointerLocked)
let fallback = HardwareInput()
fallback.mousePath = .uikit
fallback.togglePointerLock()
fallback.refreshFocus("poll")
assert(!fallback.pointerLocked)
let passive = HardwareInput()
passive.mousePath = .gcmouse // enumerated device without a raw movement report
passive.refreshFocus("attach")
assert(!passive.pointerLocked)
HardwareInput.autoLockEnabled = false
let optedOut = reset(relative: true, hidden: false)
assert(!optedOut.pointerLocked)
print("PASS release on menu, background, text input and disconnect, manual toggle and UIKit fallback")
#endif
"""


def run(source, baseline):
    with tempfile.TemporaryDirectory(prefix='phone-mouse-') as temp:
        swift = Path(temp) / 'main.swift'
        exe = Path(temp) / 'test'
        swift.write_text('import Foundation\n' + production(source, baseline) + TESTS)
        flags = ['-D', 'INSTALLED'] if baseline else []
        subprocess.run([os.environ.get('SWIFTC', 'swiftc'), *flags, swift, '-o', exe], check=True)
        subprocess.run([exe], check=True, timeout=30)


if __name__ == '__main__':
    previous = subprocess.check_output(['git', 'show', BASE + ':' + PATH], cwd=ROOT)
    assert hashlib.sha256(previous).hexdigest() == SHA256
    run(previous.decode(), True)
    run((ROOT / PATH).read_text(), False)
