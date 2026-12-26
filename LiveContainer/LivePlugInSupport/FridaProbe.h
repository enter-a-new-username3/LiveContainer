#pragma once
#import <Foundation/Foundation.h>

// Route-B TXM blessing probe (see frida-interceptor-ios26 notes).
//
// Question: can the LC host bless a guest code page by writing into the guest's
// task cross-process, when the guest is NOT CS_DEBUGGED? If yes, frida's inline
// Interceptor could work on-device with no PC debugger.
//
// This runs in the ACTIVE multitask path (SwiftUI host via NSExtension +
// LiveProcess extension via main.m), which has no LivePlugIn XPC channel, so it
// stands up its own bootstrap-named XPC service. The guest hands the host its
// task port over that channel; the host patches a probe function (mov x0,#42;
// ret); the guest calls it — 42 = blessed, crash = not.
//
// Gated by LC_FRIDA_PROBE env on the host (relayed to the app-group default
// "LCFridaProbe" the guest reads, since extensions don't inherit env).

// Host side: register the probe XPC service. Call before spawning the guest.
void LCFridaProbeHostStart(void);

// Guest side: if enabled, connect to the host, hand over the task port, call
// the patched probe function, and NSLog the verdict. Runs on a background queue.
void LCFridaProbeGuestRun(void);
