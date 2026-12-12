//
//  AntiDetect.m
//  LiveContainer
//
//  Native port of the environment-hardening hooks that previously had to run
//  through a Frida gadget. Hides the tell-tales that anti-tamper / anti-RE SDKs
//  look for when deciding an app is being sideloaded, debugged or jailbroken:
//
//    - getenv markers      (DYLD_INSERT_LIBRARIES, FRIDA/GUM_*, Xcode/DT markers)
//    - jailbreak paths      (Cydia/Substrate/var-jb/… via access/stat/lstat, which
//                            also covers -[NSFileManager fileExistsAtPath:])
//    - debugger via sysctl  (clears P_TRACED in the KERN_PROC_PID kinfo_proc)
//    - debugger via ppid    (getppid() -> 1, as if launched by launchd)
//    - debugger exception ports (task_get_exception_ports -> empty)
//
//  All hooks pass everything that is NOT a detection probe straight through, so
//  the guest app and LiveContainer behave normally otherwise. Gated by the
//  per-app "Hide LiveContainer" toggle (see DyldHooksInit).
//
#include <dlfcn.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/proc.h>
#include <mach/mach.h>
#import "../../litehook/src/litehook.h"
#import "../utils.h"

#ifndef P_TRACED
#define P_TRACED 0x00000800
#endif

#pragma mark - matchers

// Substrings that mark a jailbreak / injection probe. Matched case-insensitively
// anywhere in the path, so both "/var/jb/..." and "...MobileSubstrate..." hit.
static const char *const kHiddenPathNeedles[] = {
    "embedded.mobileprovision",
    "frida-server", "systemhook.dylib", "libjailbreak.dylib",
    "/var/jb", "/cores/binpack", "/cores/jbloader", "/jb/",
    "Cydia.app", "Sileo.app", "Zebra.app",
    "MobileSubstrate", "/etc/apt", "/var/lib/cydia", "/var/lib/undecimus",
    "/private/var/lib/cydia", "cydia.log", "mpjailbrokentest",
    "/var/log/apt", "dpkg/info/mobilesubstrate", "com.saurik",
    "/usr/libexec/cydia", "corelliumd", "/usr/share/jailbreak", ".cydia_no_stash",
};

static bool isHiddenPath(const char *p) {
    if (!p || p[0] != '/') {
        // jailbreak probes are absolute paths; skip the scan for relative ones
        // (and for embedded.mobileprovision, which is handled by the check below)
        if (!p || !strcasestr(p, "embedded.mobileprovision")) return false;
    }
    for (size_t i = 0; i < sizeof(kHiddenPathNeedles) / sizeof(*kHiddenPathNeedles); i++) {
        if (strcasestr(p, kHiddenPathNeedles[i])) return true;
    }
    return false;
}

static bool isHiddenEnv(const char *k) {
    if (!k) return false;
    if (!strcmp(k, "DYLD_INSERT_LIBRARIES")) return true;
    if (!strcmp(k, "OS_ACTIVITY_DT_MODE")) return true;
    if (!strncmp(k, "GUM_", 4)) return true;
    if (!strncmp(k, "XCode", 5) || !strncmp(k, "Xcode", 5)) return true;
    if (strcasestr(k, "FRIDA")) return true;
    return false;
}

#pragma mark - hooks

static char *(*orig_getenv)(const char *) = getenv;
static char *hook_getenv(const char *name) {
    if (isHiddenEnv(name)) return NULL;
    return orig_getenv(name);
}

static int (*orig_access)(const char *, int) = access;
static int hook_access(const char *path, int mode) {
    if (isHiddenPath(path)) { errno = ENOENT; return -1; }
    return orig_access(path, mode);
}

static int (*orig_stat)(const char *, struct stat *) = stat;
static int hook_stat(const char *path, struct stat *buf) {
    if (isHiddenPath(path)) { errno = ENOENT; return -1; }
    return orig_stat(path, buf);
}

static int (*orig_lstat)(const char *, struct stat *) = lstat;
static int hook_lstat(const char *path, struct stat *buf) {
    if (isHiddenPath(path)) { errno = ENOENT; return -1; }
    return orig_lstat(path, buf);
}

static int (*orig_sysctl)(int *, u_int, void *, size_t *, void *, size_t) = sysctl;
static int hook_sysctl(int *name, u_int namelen, void *oldp, size_t *oldlenp, void *newp, size_t newlen) {
    int ret = orig_sysctl(name, namelen, oldp, oldlenp, newp, newlen);
    // Clear P_TRACED from the process info a debugger-check reads via
    // sysctl({CTL_KERN, KERN_PROC, KERN_PROC_PID, <pid>}).
    if (ret == 0 && oldp && namelen >= 4 &&
        name[0] == CTL_KERN && name[1] == KERN_PROC && name[2] == KERN_PROC_PID) {
        if (!oldlenp || *oldlenp >= sizeof(struct kinfo_proc)) {
            struct kinfo_proc *kp = (struct kinfo_proc *)oldp;
            kp->kp_proc.p_flag &= ~P_TRACED;
        }
    }
    return ret;
}

static pid_t (*orig_getppid)(void) = getppid;
static pid_t hook_getppid(void) {
    // A non-launchd parent is a classic "I'm being debugged" signal; report 1.
    return 1;
}

static kern_return_t (*orig_task_get_exception_ports)(
    task_t, exception_mask_t, exception_mask_array_t, mach_msg_type_number_t *,
    exception_handler_array_t, exception_behavior_array_t, exception_flavor_array_t) = task_get_exception_ports;
static kern_return_t hook_task_get_exception_ports(
    task_t task, exception_mask_t mask, exception_mask_array_t masks, mach_msg_type_number_t *masksCnt,
    exception_handler_array_t handlers, exception_behavior_array_t behaviors, exception_flavor_array_t flavors) {
    kern_return_t ret = orig_task_get_exception_ports(task, mask, masks, masksCnt, handlers, behaviors, flavors);
    // Present no debug exception ports so a check can't spot an attached handler.
    if (ret == KERN_SUCCESS && masksCnt) *masksCnt = 0;
    return ret;
}

#pragma mark - install

void AntiDetectInit(void) {
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, getenv, hook_getenv, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, access, hook_access, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, stat, hook_stat, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, lstat, hook_lstat, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, sysctl, hook_sysctl, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, getppid, hook_getppid, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, task_get_exception_ports, hook_task_get_exception_ports, NULL);
}
