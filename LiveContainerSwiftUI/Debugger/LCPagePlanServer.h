//
//  LCPagePlanServer.h
//  LiveContainer
//
//  In-process servicer for Frida gum's iOS 26 / TXM "page plan" requests.
//  When a guest loads FridaGadget with code_signing:optional, gum makes code
//  pages executable by trapping brk #0x539 with a "page plan" and relying on an
//  attached debugger to stamp bytes into each page (frida#3770). This class is
//  that debugger's brains: given a gdb-remote transport already attached
//  (vAttach'd) to the guest, it runs the continue loop and services every plan.
//
//  Transport is abstracted (LCGdbTransport) so the connection layer — a
//  debugserver reached over LocalDevVPN with the pairing file — can be built
//  and swapped independently. Protocol logic here is a direct port of the
//  validated host-side handler (scratchpad/handler_rsd.py), proven on iOS 26.2.
//

#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

/// Blocking gdb-remote transport: send one packet body, get the reply body.
/// Framing ($..#cc), ack mode and QStartNoAckMode are the transport's concern.
/// `continue` ("c") blocks until the inferior next stops.
@protocol LCGdbTransport <NSObject>
/// Send a packet body (without $ / # / checksum) and return the reply body,
/// or nil if the connection ended.
- (nullable NSString *)sendPacket:(NSString *)body;
@end

@interface LCPagePlanServer : NSObject

- (instancetype)initWithTransport:(id<LCGdbTransport>)transport;

/// Optional log sink (defaults to NSLog). Called with short status lines.
@property (nonatomic, copy, nullable) void (^logHandler)(NSString *line);

/// Number of page plans serviced so far.
@property (nonatomic, readonly) NSUInteger plansServiced;

/// Run the continue/stop loop, servicing brk #0x539 page plans until the
/// inferior exits or the transport ends. Blocking; call on a background queue.
- (void)runLoop;

@end

NS_ASSUME_NONNULL_END
