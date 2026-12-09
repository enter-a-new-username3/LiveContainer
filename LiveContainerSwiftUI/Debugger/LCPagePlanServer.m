//
//  LCPagePlanServer.m
//  LiveContainer
//
//  See LCPagePlanServer.h. Port of the validated handler_rsd.py page-plan loop.
//  Protocol (frida-gum gummemory-darwin.c + frida-core debugger-mappings.vala):
//    gadget sets x0=0,x1=1337,x2=1337,x3=action,x4=plan_len,x5=plan_ptr; brk #1337.
//    action (x3): 1=RESUME 2=DETACH 3=PAGE_PLAN. Host: advance pc+4; for PAGE_PLAN
//    replay plan as M writes, set x0=0x1337 (success handshake), continue.
//    Plan bytes: u32 n_blocks; per block u64 start, u32 n_pages, n_pages*u8
//    (even idx = page's last byte, odd idx = next page's first byte). Written as
//    2-byte M writes at start + j*page_size + page_size-1.
//

#import "LCPagePlanServer.h"

static const uint32_t kFridaBrkImm = 0x539;      // 1337
static const uint64_t kMagic       = 1337;
static const uint64_t kPageSize    = 16384;      // iOS arm64 vm-page-size
static const uint32_t kBrkMask     = 0xFFE0001F;
static const uint32_t kBrkBase     = 0xD4200000;

@implementation LCPagePlanServer {
    id<LCGdbTransport> _t;
}

- (instancetype)initWithTransport:(id<LCGdbTransport>)transport {
    if ((self = [super init])) { _t = transport; }
    return self;
}

- (void)log:(NSString *)line {
    if (self.logHandler) self.logHandler(line);
    else NSLog(@"[LCPagePlan] %@", line);
}

// ---- little-endian helpers over hex strings (debugserver target byte order) ----

static uint64_t leHexToU64(NSString *hex) {
    uint64_t n = 0; int shift = 0;
    const char *s = hex.UTF8String; NSUInteger len = hex.length;
    for (NSUInteger i = 0; i + 1 < len && shift < 64; i += 2, shift += 8) {
        char buf[3] = { s[i], s[i+1], 0 };
        n |= ((uint64_t)strtoul(buf, NULL, 16)) << shift;
    }
    return n;
}

static NSString *u64ToLeHex16(uint64_t n) {
    NSMutableString *s = [NSMutableString stringWithCapacity:16];
    for (int i = 0; i < 8; i++) { [s appendFormat:@"%02x", (unsigned)(n & 0xff)]; n >>= 8; }
    return s;
}

- (uint64_t)readReg:(NSString *)regHex {
    NSString *r = [_t sendPacket:[@"p" stringByAppendingString:regHex]];
    if (r.length == 0 || [r hasPrefix:@"E"]) { [self log:[NSString stringWithFormat:@"p%@ failed: %@", regHex, r]]; return 0; }
    return leHexToU64([r stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet]);
}

// Parse a T stop reply for the thread id (…thread:<tid>;…)
static NSString *threadOfStop(NSString *stop) {
    NSRange r = [stop rangeOfString:@"thread:"];
    if (r.location == NSNotFound) return nil;
    NSUInteger i = NSMaxRange(r), j = i;
    NSCharacterSet *hex = [NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdef"];
    while (j < stop.length && [hex characterIsMember:[stop characterAtIndex:j]]) j++;
    return j > i ? [stop substringWithRange:NSMakeRange(i, j - i)] : nil;
}

- (void)runLoop {
    uint64_t plans = 0;
    while (true) {
        NSString *stop = [_t sendPacket:@"c"];
        if (stop == nil || ![stop hasPrefix:@"T"]) { [self log:[NSString stringWithFormat:@"stopped/exited: %@", stop]]; break; }

        NSString *tid = threadOfStop(stop);
        if (!tid) { [self log:[NSString stringWithFormat:@"no tid: %@", stop]]; continue; }
        [_t sendPacket:[@"Hg" stringByAppendingString:tid]];

        uint64_t pc = [self readReg:@"20"];
        NSString *instr = [_t sendPacket:[NSString stringWithFormat:@"m%llx,4", pc]];
        uint32_t iu = (uint32_t)leHexToU64(instr);
        if ((iu & kBrkMask) != kBrkBase) {
            NSString *sig = stop.length >= 3 ? [stop substringWithRange:NSMakeRange(1, 2)] : @"05";
            [self log:[NSString stringWithFormat:@"non-brk stop instr=0x%x sig=0x%@; forward", iu, sig]];
            [_t sendPacket:[NSString stringWithFormat:@"vCont;C%@:%@", sig, tid]];
            continue;
        }
        uint32_t imm = (iu >> 5) & 0xFFFF;
        NSString *pcPlus4 = [NSString stringWithFormat:@"P20=%@;thread:%@;", u64ToLeHex16(pc + 4), tid];
        if (imm != kFridaBrkImm) {
            [self log:[NSString stringWithFormat:@"brk #0x%x not ours; step over", imm]];
            [_t sendPacket:pcPlus4];
            continue;
        }
        uint64_t x1 = [self readReg:@"1"], x2 = [self readReg:@"2"], x3 = [self readReg:@"3"];
        if (x1 != kMagic || x2 != kMagic) {
            [self log:[NSString stringWithFormat:@"brk 0x539 x1=%llu x2=%llu; step over", x1, x2]];
            [_t sendPacket:pcPlus4];
            continue;
        }
        [_t sendPacket:pcPlus4];                 // advance past brk (all actions)

        if (x3 == 3) {                           // PAGE_PLAN
            uint64_t size = [self readReg:@"4"], addr = [self readReg:@"5"];
            BOOL ok = [self handlePlanAt:addr size:size];
            [_t sendPacket:[NSString stringWithFormat:@"P0=%@;thread:%@;", u64ToLeHex16(0x1337), tid]];
            plans++;
            [self log:[NSString stringWithFormat:@"plan #%llu %@", plans, ok ? @"ok" : @"FAILED"]];
            [self willChangeValueForKey:@"plansServiced"];
            _plansServiced = (NSUInteger)plans;
            [self didChangeValueForKey:@"plansServiced"];
        } else if (x3 == 1) {
            [self log:@"RESUME"];
        } else if (x3 == 2) {
            [self log:@"DETACH requested; staying attached"];
        } else {
            [self log:[NSString stringWithFormat:@"unknown action x3=%llu", x3]];
        }
    }
}

- (BOOL)handlePlanAt:(uint64_t)addr size:(uint64_t)size {
    NSString *memHex = [_t sendPacket:[NSString stringWithFormat:@"m%llx,%llu", addr, size]];
    if (memHex.length == 0 || [memHex hasPrefix:@"E"]) { [self log:[NSString stringWithFormat:@"plan read failed: %@", memHex]]; return NO; }

    NSUInteger nbytes = memHex.length / 2;
    uint8_t *b = malloc(nbytes);
    if (!b) return NO;
    const char *s = memHex.UTF8String;
    for (NSUInteger i = 0; i < nbytes; i++) { char buf[3] = { s[2*i], s[2*i+1], 0 }; b[i] = (uint8_t)strtoul(buf, NULL, 16); }

    BOOL ok = YES;
    NSUInteger off = 0;
    #define NEED(k) do { if (off + (k) > nbytes) { ok = NO; goto done; } } while (0)
    NEED(4);
    uint32_t nBlocks = (uint32_t)(b[off] | (b[off+1]<<8) | (b[off+2]<<16) | ((uint32_t)b[off+3]<<24)); off += 4;
    [self log:[NSString stringWithFormat:@"page plan: %u block(s), %llu bytes", nBlocks, size]];

    NSUInteger writes = 0;
    for (uint32_t blk = 0; blk < nBlocks && ok; blk++) {
        NEED(8); uint64_t start = 0; for (int k = 7; k >= 0; k--) start = (start << 8) | b[off+k]; off += 8;
        NEED(4); uint32_t count = (uint32_t)(b[off] | (b[off+1]<<8) | (b[off+2]<<16) | ((uint32_t)b[off+3]<<24)); off += 4;
        for (uint32_t j = 0; j < count; j += 2) {
            uint64_t lastByteAddr = start + (uint64_t)j * kPageSize + kPageSize - 1;
            uint32_t wc = (count - j >= 2) ? 2 : 1;
            NEED(wc);
            NSMutableString *payload = [NSMutableString stringWithFormat:@"%02x", b[off++]];
            if (wc == 2) [payload appendFormat:@"%02x", b[off++]];
            NSString *resp = [_t sendPacket:[NSString stringWithFormat:@"M%llx,%u:%@", lastByteAddr, wc, payload]];
            if (![resp isEqualToString:@"OK"]) { [self log:[NSString stringWithFormat:@"M fail @0x%llx: %@", lastByteAddr, resp]]; ok = NO; break; }
            writes++;
        }
    }
    if (ok) [self log:[NSString stringWithFormat:@"  applied %lu write(s)", (unsigned long)writes]];
done:
    #undef NEED
    free(b);
    return ok;
}

@end
