# WOW64 syscall returns across window callbacks

The December 19, 2026 export for run `065E9A60` covers source `8ceb8610`.
Two of Steam's 32-bit browser helpers aborted with `STATUS_STACK_OVERFLOW`
after repeated faults during exception delivery. This run recorded no CS2
process start.

## First faults

Line numbers refer to the current `sanitized/madeira-session.log`. The PE
offsets below come from static inspection of the matching IPA.

* Thread `0098` faulted writing four bytes below the WOW64 syscall trampoline.
  The saved guest return address resolves to the instruction immediately
  after the indirect call in i386 `win32u.dll`'s `NtUserDestroyWindow`
  (RVA `0x108dc`). The host link register points between a MOVZ and MOVK.
  The stored register lacks the low half the MOVZ would have set. The JIT
  allocation containing the return address had been freed and reused
  (lines 29648, 29751 and 29783–29817).
* Thread `0318` faulted at PC zero. Its native stack shows nested
  `call_window_proc` callbacks. Its link register also points inside a
  recently recycled JIT allocation (lines 39304–39311 and 39326–39375).

In both faults, x9 points to RVA `0x387ed0` of the respective ARM64
`xtajit.dll` image and x10 holds the guest trampoline address. The syscall
handler loads that exact pair at RVAs `0x109e60–0x109e70`. The unarmed
return path at `0x103374–0x1033ac` leaves both registers intact. This is
consistent with returning into overwritten code before guest register
restoration. The export cannot reconstruct the original code at either
return address or identify the exact migration that freed it.

## Required lifetime guarantee

An emulated syscall can run a native window callback that re-enters
simulation. Compiling inside that callback can move the same thread to
another code buffer without the remote sweeper setting `IosMigrated`.
The nested dispatcher also overwrites `ReturningStackLocation`. Both
threads had previously reported a dispatcher stack pointer below the
syscall caller (lines 12532–12535 and 34705–34708).

Each outstanding syscall needs a valid continuation across that re-entry,
including nested calls and calls declined for parking. A return to generated
code requires its original buffer to remain alive. A dispatcher resume
requires the matching stack, guest state and register refill. A recycled
address alone proves neither condition.
