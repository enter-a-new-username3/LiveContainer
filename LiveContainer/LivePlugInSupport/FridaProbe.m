//
//  FridaProbe.m
//  LiveContainer
//
//  Route-B TXM blessing probe. See FridaProbe.h.
//
#import "FridaProbe.h"
#import "PrivateXPC.h"
#import "LCSharedUtils.h"
#import "utils.h"
#import <xpc/xpc.h>
#import <mach/mach.h>
#import <libkern/OSCacheControl.h>
#import <unistd.h>

// mach_vm_write ships in libsystem_kernel on iOS but its <mach/mach_vm.h> header
// is gated out of the SDK, so declare it. Protects reuse LC's builtin_vm_protect
// svc trap (utils.h), which already takes a task and works cross-task.
extern kern_return_t mach_vm_write(vm_map_t target, mach_vm_address_t address, vm_offset_t data, mach_msg_type_number_t dataCnt);

extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);
#ifndef CS_OPS_STATUS
#define CS_OPS_STATUS 0
#endif
#ifndef CS_DEBUGGED
#define CS_DEBUGGED 0x10000000
#endif

enum { LCFridaProbeCmdConnect = 1, LCFridaProbeCmdBless = 2 };

// Probe target: compiles to exactly 8 bytes (mov w0,#0; ret). The host overwrites
// it with (mov x0,#42; ret). Called through a volatile pointer so it can't be
// inlined or constant-folded; kept via "used".
__attribute__((noinline, used))
static int fridaProbeTarget(void) {
    asm volatile("" ::: "memory");
    return 0;
}
static int (* volatile fridaProbeCall)(void) = fridaProbeTarget;

static NSString *ProbeServiceName(NSString *group, pid_t hostPID) {
    return [NSString stringWithFormat:@"%@.FridaProbe.%d", group, hostPID];
}

static BOOL ProbeEnabled(void) {
    if (getenv("LC_FRIDA_PROBE")) return YES;
    NSString *g = LCSharedUtils.appGroupID;
    return g.length && [[[NSUserDefaults alloc] initWithSuiteName:g] boolForKey:@"LCFridaProbe"];
}

#pragma mark - host

void LCFridaProbeHostStart(void) {
    if (!ProbeEnabled()) return;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSString *group = LCSharedUtils.appGroupID;
        if (!group.length) { NSLog(@"[FridaProbe][host] no app group"); return; }

        // Relay env -> app-group default so the guest extension (no inherited
        // env) can see the probe is enabled.
        if (getenv("LC_FRIDA_PROBE")) {
            [[[NSUserDefaults alloc] initWithSuiteName:group] setBool:YES forKey:@"LCFridaProbe"];
        }

        NSString *name = ProbeServiceName(group, getpid());
        mach_port_t service = MACH_PORT_NULL;
        kern_return_t st = bootstrap_check_in(bootstrap_port, name.UTF8String, &service);
        if (st != KERN_SUCCESS || !MACH_PORT_VALID(service)) {
            NSLog(@"[FridaProbe][host] bootstrap_check_in(%@) failed: %d", name, st);
            return;
        }

        dispatch_queue_t q = dispatch_queue_create("com.kdt.livecontainer.FridaProbe", DISPATCH_QUEUE_SERIAL);
        xpc_connection_t listener = xpc_connection_create(NULL, q);
        xpc_connection_set_event_handler(listener, ^(xpc_object_t peer) {
            if (xpc_get_type(peer) != XPC_TYPE_CONNECTION) return;
            xpc_connection_set_target_queue(peer, q);
            __weak xpc_connection_t weakPeer = peer;
            xpc_connection_set_event_handler(peer, ^(xpc_object_t event) {
                xpc_connection_t p = weakPeer;
                if (!p || xpc_get_type(event) != XPC_TYPE_DICTIONARY) return;
                if (xpc_dictionary_get_int64(event, "cmd") != LCFridaProbeCmdBless) return;

                mach_port_t guestTask = xpc_dictionary_copy_mach_send(event, "task");
                uint64_t addr = xpc_dictionary_get_uint64(event, "addr");
                BOOL valid = MACH_PORT_VALID(guestTask) && addr;
                uint32_t patch[2] = {0xD2800540 /* mov x0, #42 */, 0xD65F03C0 /* ret */};
                kern_return_t kp = KERN_FAILURE, kw = KERN_FAILURE, ke = KERN_FAILURE;
                if (valid) {
                    kp = builtin_vm_protect(guestTask, (mach_vm_address_t)addr, sizeof(patch), FALSE,
                                            VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
                    kw = mach_vm_write(guestTask, (mach_vm_address_t)addr, (vm_offset_t)patch,
                                       (mach_msg_type_number_t)sizeof(patch));
                    ke = builtin_vm_protect(guestTask, (mach_vm_address_t)addr, sizeof(patch), FALSE,
                                            VM_PROT_READ | VM_PROT_EXECUTE);
                }
                if (MACH_PORT_VALID(guestTask)) mach_port_deallocate(mach_task_self(), guestTask);

                xpc_object_t reply = xpc_dictionary_create_reply(event);
                if (reply) {
                    xpc_dictionary_set_int64(reply, "valid", valid);
                    xpc_dictionary_set_int64(reply, "kr_protect", kp);
                    xpc_dictionary_set_int64(reply, "kr_write", kw);
                    xpc_dictionary_set_int64(reply, "kr_exec", ke);
                    xpc_connection_send_message(p, reply);
                }
                NSLog(@"[FridaProbe][host] valid=%d addr=0x%llx kr_protect=%d kr_write=%d kr_exec=%d",
                      valid, addr, kp, kw, ke);
            });
            xpc_connection_resume(peer);
        });
        xpc_connection_resume(listener);

        // bootstrap_check_in gives a receive right; hand out an anonymous XPC
        // endpoint over a pipe for the guest to connect through.
        xpc_endpoint_t endpoint = xpc_endpoint_create(listener);
        dispatch_source_t src = dispatch_source_create(DISPATCH_SOURCE_TYPE_MACH_RECV, service, 0, q);
        dispatch_source_set_event_handler(src, ^{ @autoreleasepool {
            xpc_object_t request = nil;
            if (xpc_pipe_receive(service, &request, 0) || !request || xpc_get_type(request) != XPC_TYPE_DICTIONARY) return;
            xpc_object_t reply = xpc_dictionary_create_reply(request);
            if (!reply) return;
            if (xpc_dictionary_get_int64(request, "cmd") == LCFridaProbeCmdConnect) {
                xpc_dictionary_set_value(reply, "listener", endpoint);
            }
            xpc_pipe_routine_reply(reply);
        }});
        dispatch_resume(src);
        // Keep listener/endpoint/src alive for the process lifetime.
        static xpc_connection_t sListener; static xpc_endpoint_t sEndpoint; static dispatch_source_t sSrc;
        sListener = listener; sEndpoint = endpoint; sSrc = src;
        NSLog(@"[FridaProbe][host] listening on %@ (pid %d)", name, getpid());
    });
}

#pragma mark - guest

static void guestProbe(void) {
    NSString *group = LCSharedUtils.appGroupID;
    if (!group.length) { NSLog(@"[FridaProbe][guest] no app group"); return; }

    xpc_object_t props = launch_copy_extension_properties_for_pid(getpid());
    pid_t hostPID = props ? (pid_t)xpc_dictionary_get_int64(props, "XPCExtensionHostPID") : 0;
    if (hostPID <= 0) { NSLog(@"[FridaProbe][guest] could not resolve host pid"); return; }
    NSString *name = ProbeServiceName(group, hostPID);

    // The host may register slightly after we boot; retry briefly (cap ~3s —
    // we run before the guest app loads and must not trip the launch watchdog).
    mach_port_t port = MACH_PORT_NULL;
    for (int i = 0; i < 30; i++) {
        if (bootstrap_look_up(bootstrap_port, name.UTF8String, &port) == KERN_SUCCESS && MACH_PORT_VALID(port)) break;
        usleep(100000); // 0.1s
    }
    if (!MACH_PORT_VALID(port)) { NSLog(@"[FridaProbe][guest] service %@ not found", name); return; }

    xpc_object_t pipe = xpc_pipe_create_from_port(port, 0);
    mach_port_deallocate(mach_task_self(), port);
    xpc_object_t connectReq = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_int64(connectReq, "cmd", LCFridaProbeCmdConnect);
    xpc_object_t connectRep = nil;
    if (xpc_pipe_routine(pipe, connectReq, &connectRep) || !connectRep) {
        NSLog(@"[FridaProbe][guest] connect pipe routine failed"); return;
    }
    xpc_object_t endpoint = xpc_dictionary_get_value(connectRep, "listener");
    if (!endpoint || xpc_get_type(endpoint) != XPC_TYPE_ENDPOINT) {
        NSLog(@"[FridaProbe][guest] no endpoint from host"); return;
    }
    xpc_connection_t conn = xpc_connection_create_from_endpoint(endpoint);
    xpc_connection_set_event_handler(conn, ^(xpc_object_t e) {});
    xpc_connection_resume(conn);

    int csflags = 0;
    csops(getpid(), CS_OPS_STATUS, &csflags, sizeof(csflags));
    BOOL csDebugged = (csflags & CS_DEBUGGED) != 0;
    int pre = fridaProbeCall(); // expect 0

    xpc_object_t msg = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_int64(msg, "cmd", LCFridaProbeCmdBless);
    xpc_dictionary_set_mach_send(msg, "task", mach_task_self());
    xpc_dictionary_set_uint64(msg, "addr", (uint64_t)(uintptr_t)fridaProbeTarget);

    __block int64_t valid = -1, kp = -1, kw = -1, ke = -1;
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    xpc_connection_send_message_with_reply(conn, msg, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^(xpc_object_t r) {
        if (xpc_get_type(r) == XPC_TYPE_DICTIONARY) {
            valid = xpc_dictionary_get_int64(r, "valid");
            kp = xpc_dictionary_get_int64(r, "kr_protect");
            kw = xpc_dictionary_get_int64(r, "kr_write");
            ke = xpc_dictionary_get_int64(r, "kr_exec");
        }
        dispatch_semaphore_signal(done);
    });
    dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC));

    sys_icache_invalidate((void *)(uintptr_t)fridaProbeTarget, 8);
    NSLog(@"[FridaProbe][guest] csDebugged=%d valid=%lld kr_protect=%lld kr_write=%lld kr_exec=%lld pre=%d target=%p — calling patched fn",
          csDebugged, valid, kp, kw, ke, pre, fridaProbeTarget);

    int post = fridaProbeCall(); // 42 if blessed; CODESIGNING crash if the page landed unblessed
    NSLog(@"[FridaProbe][guest] RESULT post=%d (42=blessed OK, 0=patch not visible, crash-before-this-line=write landed but page not blessed)", post);
}

void LCFridaProbeGuestRun(void) {
    if (!ProbeEnabled()) return;
    // Run SYNCHRONOUSLY, before LiveContainerMain loads the guest app. The guest
    // app's own frameworks can fail to map and kill the process within ~20ms of
    // boot; doing the probe async loses that race. Blocking here keeps the process
    // alive for the probe, and the host listener is already up (started before the
    // guest spawned), so the lookup resolves immediately — total well under 1s.
    @autoreleasepool { guestProbe(); }
}
