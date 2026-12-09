# Frida-in-LiveContainer — agent guide

You are instrumenting an iOS app that runs **inside LiveContainer** on **iOS 26
(TXM)**. A helper tool, `lc-frida`, launches the guest and makes Frida's
`Interceptor` / `Memory.patchCode` / `NativeCallback` work. This guide is how to
drive it. Keep it loaded while you work.

## Mental model (read once)

- The guest runs as a separate `LiveProcess` extension. A debugger (started by
  `lc-frida`) is attached to it and **"blesses"** every page of hooked code — this
  is mandatory on iOS 26; without it hooks crash the app. You don't manage this; it
  is automatic once `lc-frida` is running.
- Each `Interceptor.attach` / `.replace` / `Memory.patchCode` you add causes a
  "page plan" to be serviced by the debugger. This is transparent but means: **the
  `lc-frida` process must stay running for the whole session**, and the **app must
  stay in the foreground** (backgrounding suspends the extension and the debugger
  session dies — hooks then fail).
- The in-app code runs through a **FridaGadget in listen mode on port 27042**,
  forwarded to `127.0.0.1:27042` on the host. You connect to process name
  **`Gadget`**.

## Start a session

Flags mirror the `frida` CLI: `-f` spawns the guest, `-l` loads a script
(repeatable), `-D` picks the device, `-U/-H/-q/-o` behave like frida.

```bash
lc-frida -f <guest-bundle-folder>              # frida REPL attached to the guest
lc-frida -f <guest-bundle-folder> -l hook.js   # auto-load script, stay attached
lc-frida -f <guest> -l a.js -l b.js -q         # multiple scripts, quiet
```

`<guest-bundle-folder>` is the app's folder name in LiveContainer, e.g.
`com.kohls.mcommerce.iphone.app`. The tool starts the tunnel, the debugger, launches
the guest fullscreen, forwards the port, and drops you in. Ctrl-C ends the session.

If you need to attach a second client while a session is already running (e.g. the
REPL is open and you want to run a one-off script), connect directly:

```bash
frida -H 127.0.0.1:27042 -n Gadget -l hook.js
frida-ps -H 127.0.0.1:27042                 # sanity check; "Gadget" should be listed
```

Do NOT run a second `lc-frida` — it would start a second debugger and launch.

## Writing scripts — this is frida 17, API matters

- **Module exports:** `Module.getGlobalExportByName('open')`.
  The old `Module.getExportByName(null, 'open')` is **removed** — using it throws
  `TypeError: not a function`.
- Per-module: `Process.getModuleByName('Foundation').getExportByName('...')`.
- ObjC available via the `ObjC` bridge; Swift via `Swift` bridge when present.
- `Interceptor.attach`, `Interceptor.replace`, `NativeCallback`, `ObjC.implement`
  all work (they go through the blessing path). `Memory.patchCode` works too.

### Hook a C function

```js
const open = Module.getGlobalExportByName('open');
Interceptor.attach(open, {
  onEnter(args) { this.path = args[0].readUtf8String(); },
  onLeave(ret)  { console.log('open', this.path, '->', ret.toInt32()); }
});
```

### Replace a function

```js
const open = Module.getGlobalExportByName('open');
const realOpen = new NativeFunction(open, 'int', ['pointer', 'int']);
Interceptor.replace(open, new NativeCallback((path, flags) => {
  const p = path.readUtf8String();
  if (p && p.includes('secret')) return -1;   // deny
  return realOpen(path, flags);
}, 'int', ['pointer', 'int']));
```

### Hook an Objective-C method

```js
if (ObjC.available) {
  const m = ObjC.classes.NSURLSession['- dataTaskWithRequest:completionHandler:'];
  Interceptor.attach(m.implementation, {
    onEnter(args) {
      const req = new ObjC.Object(args[2]);
      console.log('URL:', req.URL().absoluteString().toString());
    }
  });
}
```

### Enumerate / discover

```js
Process.enumerateModules().forEach(m => console.log(m.name, m.base));
ObjC.available && ObjC.classes.SomeClass.$ownMethods.forEach(s => console.log(s));
```

## Operating rules (respect these or hooks fail)

1. Keep `lc-frida` running the whole session. If it exits, the debugger detaches
   and new hooks will crash the app.
2. Keep the app foregrounded on the device. If the user backgrounds it, the session
   drops; restart with `lc-frida` and relaunch.
3. Add hooks incrementally and watch the `lc-frida` output: each hook should print a
   `[handler] plan #N ok`. A `FAILED` there means that hook didn't bless — treat the
   hooked code as unsafe to run.
4. For repeatable runs from a clean state, enable the guest's **"Reset app data on
   every launch"** toggle in LiveContainer (wipes the data container each launch).

## Troubleshooting (self-diagnose)

| Symptom | Meaning | Action |
|---|---|---|
| `Module.getExportByName is not a function` | frida 17 API | use `Module.getGlobalExportByName` |
| hooks hang / `frida-ps` hangs | debugger session died | ensure app foreground; restart `lc-frida` |
| app crashes right after a hook | that page wasn't blessed (`plan FAILED` / session dead) | restart `lc-frida`, re-add the hook, keep app foreground |
| `not permitted by code-signing policy` | gadget config wrong | needs `code_signing: optional` in FridaGadget.config |
| `lc-frida` can't find the app | wrong bundle-folder name | list with `pymobiledevice3 apps afc <LC-bundle> ... ls /Documents/Applications` |
| nothing attaches after launch | guest didn't launch as multitask | multitask is required; `lc-frida` forces it — confirm you used `lc-frida`, not a manual tap |

## What you cannot do

- You cannot make hooks work without `lc-frida` (or an equivalent attached
  debugger) — on iOS 26 a process can't bless its own code pages. There is no
  in-app-only mode.
- You cannot background the app and keep hooking.
- Spawning a fresh gadget per hook is unnecessary — one session services all hooks.
