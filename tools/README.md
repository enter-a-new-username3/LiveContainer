# tools/lc-frida

Launch a LiveContainer guest with a working Frida session on iOS 26 (TXM) and
attach — in one command. See [`../docs/native-frida/RE-RUNBOOK.md`](../docs/native-frida/RE-RUNBOOK.md)
for the full background and the manual fallback.

## Install

```bash
pip install pymobiledevice3 frida-tools      # run lc-frida with this Python
# put it on PATH (pick one):
ln -s "$PWD/lc-frida" /usr/local/bin/lc-frida
#   or: cp lc-frida ~/.local/bin/
```

`lc-frida` is a single self-contained script (it embeds the page-plan handler).
It finds `pymobiledevice3` and `frida` on your `PATH`; override with `PMD3_BIN`
/ `FRIDA_BIN` if needed.

## Use

Flags mirror the `frida` CLI where sensible:

```bash
lc-frida -f <guest-bundle-folder>         # spawn guest (e.g. com.kohls.mcommerce.iphone.app)
lc-frida -f <guest> -l hook.js            # load a script (-l repeatable)
lc-frida -f <guest> -l a.js -l b.js -q    # multiple scripts, quiet mode
lc-frida -f <guest> -D <udid>             # pick device (also -U, -H, -o like frida)
lc-frida <guest>                          # positional alias for -f
lc-frida -f <guest> --windowed            # floating window (default is fullscreen)
lc-frida -f <guest> --no-frida            # launch + attach only
```

frida-parity flags: `-f/--file` (spawn), `-l/--load` (repeatable), `-D/--device`,
`-U/--usb` (default, accepted), `-H/--host` (default `127.0.0.1:27042`), `-q/--quiet`,
`-o/--output`. Extras: `--container`, `--lc-bundle`, `--windowed`, `--no-frida`.
The guest launches **fullscreen by default**; pass `--windowed` for a floating window.

It starts `remote tunneld` if needed (sudo, once), services frida's page plans
over debugserver (attach-at-birth), tells LiveContainer to launch the guest into a
fullscreen multitask `LiveProcess` extension, forwards `:27042`, and drops you into
the frida REPL. Ctrl-C tears it down.

## Requirements

- A LiveContainer build with the `LC_LAUNCH_BUNDLE` env hook (this repo).
- The guest's `FridaGadget.dylib` + `FridaGadget.config` (`code_signing: optional`,
  `on_load: resume`) in its LiveContainer tweak folder, tweaks signed.
- Developer Mode on; device paired.
