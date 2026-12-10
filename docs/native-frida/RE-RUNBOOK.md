# Reverse-engineering a guest app with Frida in LiveContainer (iOS 26 / TXM)

How to launch a guest app under LiveContainer with a **working Frida Interceptor**
on iOS 26, using the **host route**: a computer attached to the device services
frida-gum's page-plan protocol over `debugserver`.

> Why a computer is needed: on iOS 26 (TXM) a process cannot make its own code
> pages executable. frida-gum fires `brk #0x539` with a "page plan"; an attached
> **debugger** must write each page boundary (through the kernel debug path, to a
> `CS_DEBUGGED` target) to "bless" the page. A process cannot bless its own pages,
> so the in-app toggle alone cannot work — see `PLAN.md`. This runbook is the
> proven, working path.

## One-command launch (`lc-frida`)

With the LiveContainer build that has the **`LC_LAUNCH_BUNDLE` env hook**, the whole
flow below is a single command — no manual tapping, no manual attach:

```bash
tools/lc-frida com.kohls.mcommerce.iphone.app          # REPL (fullscreen by default)
tools/lc-frida com.kohls.mcommerce.iphone.app -l hook.js
tools/lc-frida com.kohls.mcommerce.iphone.app --windowed    # floating window instead
```

`tools/lc-frida` is a self-contained single file (`pip install pymobiledevice3
frida-tools`; see `tools/README.md` to put it on your `PATH`).

It reads the current RSD tunnel, starts the page-plan handler (attach-at-birth),
`dvt launch`es LiveContainer with `--env LC_LAUNCH_BUNDLE=<app> LC_LAUNCH_MULTITASK=1`
(LC then launches the guest straight into a `LiveProcess` extension), forwards
`27042`, and drops you into frida. Ctrl-C tears it all down. It **auto-starts
`remote tunneld`** if it isn't running (prompts for sudo once, then leaves the
daemon up for next time). The manual steps below are the fallback / explanation of
what the tool does.

> How the env hook works: on startup LiveContainer reads `LC_LAUNCH_BUNDLE`
> (optional `LC_LAUNCH_CONTAINER`, `LC_LAUNCH_MULTITASK`) and synthesizes its own
> `livecontainer://livecontainer-launch?bundle-name=…&multitask=1` deep link. The
> guest no longer needs its multitask toggle pre-set — `multitask=1` forces it.

## Requirements

- Device: iOS 26.x, developer-trusted, reachable over USB (or Wi-Fi).
- Host (Linux/macOS):
  - `pymobiledevice3` (used here from `/home/ted/.venv/bin/python -m pymobiledevice3`)
  - `frida` **17.x** tools (`frida`, `frida-ps`)
  - `docs/native-frida/handler_rsd.py` (the page-plan handler, in this repo)
- LiveContainer installed, with the guest app imported.
- `FridaGadget.dylib` (universal arm64 + arm64e, matching your frida version) and a
  `FridaGadget.config` placed in the guest's tweak folder (see one-time setup).

## One-time setup: gadget + config in the tweak folder

1. Put `FridaGadget.dylib` and `FridaGadget.config` in a tweak subfolder, e.g.
   `Documents/Tweaks/frida/` inside the LiveContainer container.
2. `FridaGadget.config` **must** be:
   ```json
   {
     "interaction": { "type": "listen", "address": "0.0.0.0", "port": 27042,
                      "on_port_conflict": "pick-next", "on_load": "resume" },
     "code_signing": "optional"
   }
   ```
   - `on_load: resume` — NOT `wait`. `wait` blocks the extension's main thread →
     iOS watchdog SIGTERM (0x0f) → launch "crash".
   - `code_signing: optional` — lets gum use the page-plan path. `required` → hooks
     fail with "not permitted by code-signing policy".
3. In LiveContainer, select the tweak folder for the app (sets `LCTweakFolder`) OR
   put the gadget in the global `Documents/Tweaks/` root. **Tap "sign tweaks"** so
   the gadget is LC-signed (unsigned → `dlopen` fails signature).
4. Leave the per-app **"Frida Interceptor support (iOS 26)"** toggle **OFF**. The
   host debugger does the blessing; the in-app handler is a non-working path and
   will crash if left on.

### Uploading files to the device (headless)

The LiveContainer container is reachable over AFC (house-arrest). Bundle id is
`com.kdt.livecontainer.*` (list with `pymobiledevice3 apps list`). Drive the AFC
shell over stdin, e.g.:

```bash
RSD="<rsd-addr> <rsd-port>"   # see step 1 below
printf 'push FridaGadget.dylib /Documents/Tweaks/frida/FridaGadget.dylib\n\
push FridaGadget.config /Documents/Tweaks/frida/FridaGadget.config\n\
ls /Documents/Tweaks/frida\nexit\n' \
 | python -m pymobiledevice3 apps afc com.kdt.livecontainer.<SUFFIX> --rsd $RSD
```

## Launch procedure (every session)

### 1. Start the tunnel, get the current RSD address

```bash
sudo python -m pymobiledevice3 remote tunneld        # leave running
curl -s http://127.0.0.1:49151/                      # -> tunnel-address + tunnel-port
```

The address/port **rotate** whenever the app or device churns. Whenever a step
reports `Network is unreachable`, re-`curl` and use the new values.

### 2. Start the page-plan handler (attach at birth)

```bash
PYTHONUNBUFFERED=1 python docs/native-frida/handler_rsd.py <rsd-addr> <rsd-port> LiveProcess
```

It connects, prints `vAttachWait 'LiveProcess' (launch the app now)...`, and waits.
`LiveProcess` is the extension process name used by a **multitask** launch.

### 3. Launch the guest via MULTITASK, keep it foreground

- Use LiveContainer's **multitask / multi-window** launch (NOT a normal tap). A
  normal tap runs the guest *inside* the LiveContainer process — there is no
  `LiveProcess` extension to attach to, and it hits the broken in-app path.
- The handler should print `vAttachWait -> T11...` then `plan #1..#6 ok` — six
  load-time blessings. Frida is now live.
- **Keep the app in the foreground for the whole session.** Backgrounding the
  extension suspends it → watchdog drops the (single, fragile) debugserver session.

### 4. Forward the gadget port and connect your client

```bash
python -m pymobiledevice3 usbmux forward 27042 27042   # leave running
frida -H 127.0.0.1:27042 -n Gadget                     # REPL
frida -H 127.0.0.1:27042 -n Gadget -l your_script.js
```

The gadget appears as process **`Gadget`**. Every `Interceptor.attach` /
`Memory.patchCode` posts another page plan; the handler services it live (watch its
log for `plan #N ok`).

## Smoke test

```js
// frida 17 API: getGlobalExportByName, NOT the old Module.getExportByName(null, ...)
const open = Module.getGlobalExportByName('open');
let hits = 0;
Interceptor.attach(open, { onEnter(args) { hits++; } });
const openFn = new NativeFunction(open, 'int', ['pointer', 'int']);
const fd = openFn(Memory.allocUtf8String('/etc/hosts'), 0);
console.log(JSON.stringify({ attach: 'ok', fd, hits }));   // -> {"attach":"ok","fd":59,"hits":1}
```

`hits: 1` with no code-signing error = Interceptor works. `ObjC.implement`,
`Interceptor.replace`, and `NativeCallback` work the same way (each posts a plan).

## Reset app data each launch (optional)

For repeatable RE, enable the per-app **"Reset app data on every launch"** toggle so
every launch starts from a clean data container.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `Network is unreachable` to RSD | Tunnel address/port rotated | `curl http://127.0.0.1:49151/`, rerun handler with new values |
| Handler never leaves `vAttachWait` | Normal tap, not multitask; or wrong process name | Launch via multitask (spawns `LiveProcess`) |
| App crashes at launch (watchdog, SIGTERM 0x0f) | `on_load: wait` in config | Set `on_load: resume` |
| Hook → "not permitted by code-signing policy" | `code_signing: required` | Set `code_signing: optional` |
| App crash `CODESIGNING / Invalid Page` in `serviceFridaPagePlan` | In-app toggle left ON (single-process can't bless) | Turn the "Frida Interceptor support" toggle OFF; use this host route |
| `dlopen` of gadget fails signature | Gadget not LC-signed | Tap "sign tweaks" in LiveContainer |
| Session drops mid-RE | Extension backgrounded/suspended | Keep app foreground; rerun handler + relaunch |
| `frida-ps` / hooks hang | Handler died (connection terminated) | Restart handler (step 2) + relaunch guest (step 3) |
| `Module.getExportByName is not a function` | frida 17 API change | Use `Module.getGlobalExportByName(name)` |

## Files

- `docs/native-frida/handler_rsd.py` — the page-plan handler (self-contained,
  opens `com.apple.internal.dt.remote.debugproxy` over RSD, services `brk #0x539`).
- `docs/native-frida/PLAN.md` — why in-app single-process is impossible, and the
  native-build options (vendor idevice, or ptrace parent→child).
