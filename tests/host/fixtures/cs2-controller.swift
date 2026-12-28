// check-controller-delivery.py supplies production GamepadInput methods, touch
// state, PadKeyboardMouse, bindings, motion helpers and renderCursor below.
// All framework callbacks are driven synchronously by the test.
import Foundation

struct SerialFixture {
    func async(_ work: () -> Void) { work() }
}
final class GCControllerButtonInput {
    var isPressed = false
    var value: Float = 0
}
struct Axes {
    let up = GCControllerButtonInput(), down = GCControllerButtonInput()
    let left = GCControllerButtonInput(), right = GCControllerButtonInput()
    let xAxis = GCControllerButtonInput(), yAxis = GCControllerButtonInput()
}
final class GCExtendedGamepad {
    let leftThumbstick = Axes(), rightThumbstick = Axes(), dpad = Axes()
    let buttonA = GCControllerButtonInput(), buttonB = GCControllerButtonInput()
    let buttonX = GCControllerButtonInput(), buttonY = GCControllerButtonInput()
    let buttonMenu = GCControllerButtonInput(), buttonOptions = GCControllerButtonInput()
    let buttonHome = GCControllerButtonInput()
    let leftThumbstickButton = GCControllerButtonInput(), rightThumbstickButton = GCControllerButtonInput()
    let leftShoulder = GCControllerButtonInput(), rightShoulder = GCControllerButtonInput()
    let leftTrigger = GCControllerButtonInput(), rightTrigger = GCControllerButtonInput()
    var valueChangedHandler: ((GCExtendedGamepad, GCControllerButtonInput) -> Void)?
    func changed() { valueChangedHandler!(self, buttonA) }
}
final class GCController {
    static var devices: [GCController] = []
    static func controllers() -> [GCController] { devices }
    var handlerQueue: SerialFixture?
    var extendedGamepad: GCExtendedGamepad? = GCExtendedGamepad()
    var microGamepad: Bool?
}
final class LibraryController {
    static let shared = LibraryController()
    var ownsInput = false
    @discardableResult
    func sample(buttons: UInt16, lx: Int16, ly: Int16) -> UInt16 { buttons }
}
struct LogStore { static let shared = LogStore(); func log(_ s: String) {} }
enum RunEvidenceSchema { static func mono() -> UInt64 { ticks } }
enum RunEvidenceRecorder {
    static func inputBindings(_ fields: [String: String]) {}
    static func controllerDiscovery(reason: String, enumeratedNS: UInt64, total: Int?, extended: Int?,
                                    micro: Int?, cached: Int, timer: Bool, active: Bool, keyboardMouse: Bool) {}
}
struct winios_gamepad {
    var connected = 0
    var buttons: UInt16 = 0
    var left_trigger: UInt8 = 0, right_trigger: UInt8 = 0
    var lx: Int16 = 0, ly: Int16 = 0, rx: Int16 = 0, ry: Int16 = 0
}
var published = [winios_gamepad?](repeating: nil, count: 4)
var accepting = true
func winios_input_accepting() -> Int { accepting ? 1 : 0 }
func winios_input_context(_ mask: Int, _ blocked: Int) { accepting = blocked == 0 }
func winios_gamepad_set_state(_ slot: Int32, _ pad: UnsafePointer<winios_gamepad>?) {
    published[Int(slot)] = pad?.pointee
}
func winios_hidpad_set_state(_ value: Int?) {}
func winios_gamepad_set_vibration(_ slot: Int32, _ l: Int, _ r: Int) {}
func madeira_pad_output_set_slot(_ i: Int32, _ controller: GCController?) {}
func madeira_pad_output_set_active(_ i: Int) {}

final class GamepadInput {
    static let shared = GamepadInput()
    static let enabled = true, keyboardMouseAvailable = true, slot0Reconnect = true
    static var diagLeft = [Int](repeating: 0, count: 4), diagLive = [Bool](repeating: false, count: 4)
    let queue = SerialFixture()
    var profiles = [GCExtendedGamepad?](repeating: nil, count: 4)
    var controllers = [GCController?](repeating: nil, count: 4)
    var joinedAt = [UInt64](repeating: 0, count: 4), batteryNextRead = [UInt64](repeating: 0, count: 4)
    var vacMarkerPressed = [Bool](repeating: false, count: 4)
    var keyboardMouseOn = false, active = false, hidActive = false, hidKeepsXInput = false
    var keyboardMouse: PadBindings?
    var touchState = TouchGamepadState()
    var timer: Bool?
    func updateTimer() {}
    func clearBattery(_ i: Int) {}
    func publishBattery(_ i: Int, pad: GCExtendedGamepad?) {}
    func publishHID(_ state: winios_gamepad, live: GCExtendedGamepad?, pad: GCExtendedGamepad?) {
        assertionFailure("Translated physical input reached HID")
    }
    func devices(_ devices: [GCController]) {
        GCController.devices = devices
        refreshControllers(reason: "controller-notification")
    }
    func active(_ value: Bool) { setActive(value) }
    // PRODUCTION_SAMPLER
}

struct PadStickMouse {
    static var shared = PadStickMouse()
    var controllerConnected = true
}
final class DirectCursorOverlay {
    static let shared = DirectCursorOverlay()
    var visible = false
    func render(visible: Bool, x: Int, y: Int) { self.visible = visible }
}
struct Cursor {
    static let phoneRouting = true
    var pointerLocked = false
    var baseFocused = true, mouseConnected = false, mouseFocused = false
    var mouseInUse = true, directCursorLive = true
    var cursorState = (shown: 1, x: 0, y: 0)
    var lastAbsolute: (x: Int, y: Int)?
    func visible() -> Bool { renderCursor(); return DirectCursorOverlay.shared.visible }
    // PRODUCTION_CURSOR
}

func checkCS2Controller() {
    assert(PadProfile.targetsCS2(nativeSteamAppID: 730, entryAppID: nil, dockID: nil))
    assert(PadProfile.targetsCS2(nativeSteamAppID: nil, entryAppID: 730, dockID: nil))
    assert(PadProfile.targetsCS2(nativeSteamAppID: nil, entryAppID: nil, dockID: 730))
    assert(!PadProfile.targetsCS2(nativeSteamAppID: 440, entryAppID: 730, dockID: 730))
    assert(!PadProfile.targetsCS2(nativeSteamAppID: nil, entryAppID: nil, dockID: nil))
    assert(PadProfile.resolve(mode: nil, cs2: false) == .native)
    for mode in ["native", "dinput", "unknown"] {
        assert(PadProfile.resolve(mode: mode, cs2: true) == .native)
    }
    assert(PadProfile.resolve(mode: "keys", cs2: true) == .keys)
    let mode = PadProfile.resolve(mode: nil, cs2: true)
    let bindings = PadBindings.build(controls: [], profile: mode)
    assert(mode == .cs2 && bindings.evidence["source"] == "cs2-gamepad-v1")
    let controls = [TouchControl(padBinding: "A", action: .key(1)), TouchControl(padBinding: "X", action: .key(2))]
    let custom = PadBindings.build(controls: controls, binds: ["X": .key(3), "RS": .joystickArrows], profile: mode)
    assert(custom.buttons["A"] == .key(1) && custom.buttons["X"] == .key(3) && !custom.usesMouseStick)
    assert(bindings.buttons["X"] == .key(0x52) && PadBindings.template.buttons["X"] == .key(0x45))

    let host = GamepadInput.shared, first = GCController(), pad = first.extendedGamepad!
    func clear() { keys.removeAll(); mouse.removeAll(); motions.removeAll() }
    clear()
    host.active(true)
    // Before automatic routing an unconfigured launch left keyboardMouse nil.
    // Replay the observed B and right-stick input through that native route.
    host.devices([first])
    pad.buttonB.isPressed = true; pad.rightThumbstick.xAxis.value = 0.5; pad.changed()
    assert(published[0]?.buttons == 0x2000 && published[0]?.rx == 16384)
    assert(keys.isEmpty && motions.isEmpty && mouse.isEmpty)
    host.devices([])
    pad.buttonB.isPressed = false; pad.rightThumbstick.xAxis.value = 0
    host.setKeyboardMouse(bindings)
    assert(published[0] == nil)
    host.devices([first])
    assert(host.keyboardMouseOn && published[0] == nil)
    let buttons: [(GCControllerButtonInput, Int32)] = [
        (pad.buttonA, 32), (pad.buttonB, 17), (pad.buttonX, 82), (pad.buttonY, 81),
        (pad.leftShoulder, 69), (pad.rightShoulder, 52), (pad.leftThumbstickButton, 16),
        (pad.rightThumbstickButton, 70), (pad.buttonMenu, 27), (pad.buttonOptions, 9),
        (pad.dpad.up, 66), (pad.dpad.down, 51), (pad.dpad.left, 49), (pad.dpad.right, 50)]
    for (button, vk) in buttons {
        clear()
        button.isPressed = true; pad.changed(); pad.changed()
        button.isPressed = false; pad.changed()
        assert(keys.elementsEqual([(vk, Int32(1)), (vk, Int32(0))], by: ==))
        assert(published[0] == nil && mouse.isEmpty && motions.isEmpty)
    }
    for (trigger, flag) in [(pad.rightTrigger, UInt32(2)), (pad.leftTrigger, UInt32(8))] {
        clear()
        trigger.value = 0.49; pad.changed(); assert(mouse.isEmpty)
        trigger.value = 0.5; pad.changed(); trigger.value = 1; pad.changed()
        trigger.value = 0; pad.changed()
        assert(mouse == [flag, flag * 2])
    }
    var cursor = Cursor()
    assert(cursor.visible())
    cursor.baseFocused = false; assert(!cursor.visible())
    cursor.baseFocused = true; cursor.mouseConnected = true; assert(!cursor.visible())
    cursor.mouseFocused = true; assert(cursor.visible())
    cursor.pointerLocked = true; assert(!cursor.visible())
    cursor.pointerLocked = false; assert(cursor.visible())
    cursor.mouseFocused = false
    cursor.mouseConnected = false; cursor.cursorState.shown = 0; assert(!cursor.visible())

    let ls = pad.leftThumbstick, rs = pad.rightThumbstick
    let directions: [(Float, Float, Set<Int32>)] = [
        (0,0.3,[]), (0,1,[87]), (1,1,[87,68]), (1,0,[68]), (1,-1,[68,83]),
        (0,-1,[83]), (-1,-1,[83,65]), (-1,0,[65]), (-1,1,[65,87])]
    for (x,y,expected) in directions {
        clear()
        ls.xAxis.value = x; ls.yAxis.value = y; pad.changed()
        ls.xAxis.value = 0; ls.yAxis.value = 0; pad.changed()
        assert(keys.count == expected.count * 2)
        for edge: Int32 in [0,1] { assert(Set(keys.filter { $0.1 == edge }.map { $0.0 }) == expected) }
    }
    func aim(_ profile: PadBindings, _ x: Float, _ y: Float) -> (Int32, Int32) {
        host.setKeyboardMouse(profile)
        clear()
        rs.xAxis.value = x; rs.yAxis.value = y
        for _ in 0..<100 { pad.changed() } // 400 ms of the fixture clock
        rs.xAxis.value = 0; rs.yAxis.value = 0; pad.changed()
        return motions.reduce((0,0)) { ($0.0 + $1.0, $0.1 + $1.1) }
    }
    // MotionCarry truncates subpixel carry before releasing a stick.
    let regular = aim(.template, 1, 0), fast = aim(bindings, 1, 0), up = aim(bindings, 0, 1)
    assert((143...144).contains(regular.0) && regular.1 == 0)
    assert((575...576).contains(fast.0) && fast.1 == 0)
    assert(up.0 == 0 && (-576 ... -575).contains(up.1))
    assert(aim(bindings, 0.1, 0) == (0,0))
    let fine = aim(bindings, 0.25, 0)
    assert(fine.0 > 0 && fine.0 < 20 && fine.1 == 0)

    // Focus loss, session menu and app inactivity each release once. Holding
    // the stick at 25% must not satisfy the mouse's 15% neutral requirement.
    for pause in 0...2 {
        clear()
        pad.buttonA.isPressed = true; pad.rightTrigger.value = 1; pad.changed()
        switch pause {
        case 0: accepting = false
        case 1: LibraryController.shared.ownsInput = true
        default: host.active(false)
        }
        pad.changed(); pad.changed()
        assert(published[0] == nil && mouse == [2,4])
        assert(keys.elementsEqual([(32,1),(32,0)], by: ==))
        clear()
        rs.xAxis.value = 0.25
        accepting = true; LibraryController.shared.ownsInput = false; host.active(true)
        for _ in 0..<25 { pad.changed() }
        assert(motions.isEmpty && keys.isEmpty && mouse.isEmpty)
        pad.buttonA.isPressed = false; pad.rightTrigger.value = 0; rs.xAxis.value = 0; pad.changed()
    }
    // A same-turn replacement never produces an intermediate nil sample.
    clear()
    let replacement = GCController(), newPad = replacement.extendedGamepad!
    pad.buttonB.isPressed = true; pad.changed()
    newPad.buttonB.isPressed = true
    host.devices([replacement])
    assert(pad.valueChangedHandler == nil && keys.elementsEqual([(17,1),(17,0)], by: ==))
    newPad.changed(); assert(keys.count == 2)
    newPad.buttonB.isPressed = false; newPad.changed()
    newPad.buttonB.isPressed = true; newPad.changed(); assert(keys.count == 3)
    host.devices([]); assert(keys.count == 4 && keys.last!.1 == 0)
    newPad.buttonB.isPressed = false
    host.devices([replacement])
    clear()
    // Changing an active profile releases the original key. Reapplying an
    // identical profile does not interrupt a hold.
    newPad.buttonX.isPressed = true; newPad.changed()
    host.setKeyboardMouse(bindings); assert(keys.count == 1)
    host.setKeyboardMouse(custom)
    assert(keys.elementsEqual([(82,1),(82,0)], by: ==))
    newPad.buttonX.isPressed = false; newPad.changed()
    newPad.buttonX.isPressed = true; newPad.changed()
    newPad.rightThumbstick.yAxis.value = 1; newPad.changed()
    assert(keys.suffix(2).elementsEqual([(3,1),(38,1)], by: ==) && motions.isEmpty)
    // Touch remains independently visible and explicit native mode restores
    // physical state without replaying the translated buttons.
    let id = UUID()
    host.touchState.configure([id])
    host.touchState.update(owner: UUID(), control: id, value: GamepadSample(buttons: 1))
    newPad.changed(); assert(published[0]?.buttons == 1 && published[0]?.ry == 0)
    host.touchState.configure([])
    host.hidActive = true; newPad.changed(); assert(published[0] == nil)
    host.hidActive = false; host.setKeyboardMouse(nil)
    assert(!host.keyboardMouseOn && published[0]?.buttons == 0x4000 && published[0]?.ry == 32767)
    assert(!PadKeyboardMouse.shared.holding)
    print("CS2 controller PASS: native Steam launch wiring, automatic/explicit profiles, hotplug, all buttons, WASD, aim, cursor, focus, reconnect, touch and native fallback")
}
