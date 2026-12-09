# Native Frida Interceptor support (iOS 26 / TXM) in LiveContainer

Goal: `Interceptor` / `Memory.patchCode` work for a guest running FridaGadget on
iOS 26, using only LiveContainer itself — no external computer, no StikDebug, no
second sideload slot. Survives reboots; usable like any guest launch.

## Why this is needed
On iOS 26 (TXM) a process can't make its own code pages executable. frida-gum
17.9.7+ handles this by trapping `brk #0x539` with a "page plan" and relying on
an **attached debugger** to stamp bytes into each page (frida#3770). With no
debugger, the gadget SIGTRAPs at load. So LiveContainer must act as that debugger
for its guest.

## Proven (2026-12-09, host scaffold)
Serviced the page plans from an external debugger (Linux over debugserver) →
`Interceptor.attach` AND `Interceptor.replace` work on iOS 26.2 inside LC.
The servicing protocol is validated; its port is `LCPagePlanServer` (compiled).
Details + working recipe: memory `frida-interceptor-ios26-selfdebug`.

## Architecture
- Guest runs in a **LiveProcess helper/extension** (separate PID; already
  supported, commit 69f82cc). Multitask launch already does this and exposes the
  PID (`DecoratedAppSceneViewController`).
- **Host LC process is the debugger.** It reaches the device's `debugserver`
  (`com.apple.internal.dt.remote.debugproxy` on iOS 17+), attaches to the helper
  PID, and runs the page-plan loop for the helper's lifetime.
- Gadget loaded via TweakLoader from the guest's `Tweaks/<folder>/`, config
  `code_signing:optional`, `on_load:resume` (NOT `wait` — blocking the helper's
  main thread trips the iOS extension watchdog → SIGTERM).
- A new JIT-enabler option selects this path; no StikDebug / second instance.

A process can't debug itself, which is why the guest must be a **separate helper
process** and the host LC is the debugger. That split is the whole point.

## Components / phases

### A. Page-plan servicer — DONE (this branch)
`LiveContainerSwiftUI/Debugger/LCPagePlanServer.{h,m}`. Pure logic over an
abstract `LCGdbTransport` (blocking `sendPacket:`). Direct port of the validated
`handler_rsd.py`. Unused until the transport (B) is wired.

### B. In-process servicing — ATTEMPTED AND DISPROVEN (removed)
An in-process attempt (commit 03e15c6) was built and tested on-device, and it
**crashes**: `EXC_BAD_ACCESS / KERN_PROTECTION_FAILURE`, termination namespace
CODESIGNING "Invalid Page", faulting in the `memcpy` inside the page-plan
servicer. `builtin_vm_protect` returned success but the store still faulted —
**TXM blocks in-process writes to frida's code pages.**

frida's own source confirms why (scratchpad/pageplan/gummemory-darwin.c
`_gum_darwin_bless_code_pages`, debugger-mappings.vala `handle_page_plan`): the
page plan writes each page's *own current bytes back to itself*. The content is
irrelevant — the point is that a **debugger's write through the kernel debug path,
to a `CS_DEBUGGED` target, "blesses" the page as CS-validated executable**. A
single process cannot bless its own pages (it can't even make them writable, and
a self-write wouldn't bless). **Conclusion: single-process in-app Frida on TXM is
impossible.** The in-process code + per-app toggle were reverted (commit removing
`LCEnableFridaPagePlanHandler` / `serviceFridaPagePlan` / `enableFridaDebugger`).

Working alternative today: the **host route** — a computer services the page plans
over `debugserver`. Proven and documented in `RE-RUNBOOK.md` (+ `handler_rsd.py`).

### B(future). On-device debugserver transport — THE HEAVY LIFT (not built)
Need a lockdown + RemoteServiceDiscovery + debugproxy (gdb-remote) client inside
LC, reaching the device's debugserver over **LocalDevVPN** (loopback, the same
the SideStore half + StikDebug use) with the user's **pairing file**. On iOS 17+
this means the RSD/RemoteXPC tunnel, not plain lockdown.

Options (decide first):
1. **Vendor `idevice`** (jkcoxson, Rust) — exactly what StikDebug uses. Build a
   static lib for arm64/arm64e, expose a tiny C FFI: connect(pairing) →
   open debugproxy → send/recv gdb packet. Wrap as an `LCGdbTransport`. Proven,
   but a Rust toolchain + lib in the build. StikDebug's `JITEnableContext.swift`
   is the reference for the exact call sequence (`process_control_launch_app`,
   `debugserver_command_*`, `vAttach`).
2. **Lift `minimuxer`** from the bundled SideStore (also Rust) — the muxer is
   already inside the SideStore binary; unclear how to call it as a lib here.
3. Pure C/ObjC client — large (TLS, lockdown, RSD/RemoteXPC). Not worth it.

Recommendation: (1) vendor `idevice`. Transport interface is already defined by
`LCGdbTransport`; B just has to implement `sendPacket:` + an attach entry point.

Open question to verify early: can LC (an app) establish the iOS 17+ RSD tunnel
to its OWN device's debugserver over LocalDevVPN, and `vAttach` a sibling helper
PID? StikDebug does the attach part; confirm the RSD-tunnel-from-on-device path.

### C. Launch wiring
- New `JITEnabler` case e.g. `.builtinDebugger` (see `LCSettingsView` enum, used
  in `LCUtilsExtensions.swift`).
- On launch with this option: start the guest in a LiveProcess helper, learn its
  PID (as multitask already does), then on a background queue: transport.attach(pid)
  → `LCPagePlanServer runLoop` for the helper's lifetime.
- Keep the gadget config as above; keep the debugger attached the whole time
  (every new `Interceptor.attach` posts another plan).

### D. UX
- Per-app toggle "Frida (built-in debugger)" that sets the gadget tweak folder,
  the config (`optional`/`resume`), and the JIT enabler. One switch for RE.
- Pairs with the new "reset data on every launch" option
  (branch `feature/reset-data-on-launch`).

## Build
No local Xcode (Linux dev box) — build via GitHub Actions on the fork
(`xcode-27`). See memory `livecontainer-fork-ci`. Vendored Rust lib (B) must be
prebuilt or built in CI for arm64/arm64e.
