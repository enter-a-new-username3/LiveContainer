#!/usr/bin/env python3
# Self-contained page-plan handler: opens debugproxy over RSD itself (no external
# forwarder), attaches to the target (pid or name-at-birth), services brk #0x539.
import sys, re, asyncio
from pymobiledevice3.remote.remote_service_discovery import RemoteServiceDiscoveryService

DEBUGPROXY = "com.apple.internal.dt.remote.debugproxy"
FRIDA_BRK_IMM = 0x539
MAGIC = 1337
PAGE_SIZE = 16384
BRK_MASK, BRK_BASE = 0xFFE0001F, 0xD4200000

def le(h): return int.from_bytes(bytes.fromhex(h), "little")
def le16(n): return n.to_bytes(8, "little").hex()

class AGDB:
    def __init__(self, svc): self.svc = svc; self.ack = True; self.buf = b""
    @staticmethod
    def _csum(b): return sum(b) & 0xff
    async def _readn(self, n):
        while len(self.buf) < n:
            self.buf += await self.svc.recvall(n - len(self.buf))
        out, self.buf = self.buf[:n], self.buf[n:]
        return out
    async def send(self, body):
        b = body.encode()
        await self.svc.sendall(b"$" + b + b"#" + f"{self._csum(b):02x}".encode())
        if self.ack:
            while (await self._readn(1)) not in (b"+", b"-"): pass
        return await self.recv()
    async def recv(self):
        while True:
            c = await self._readn(1)
            if c == b"$": break
        body = b""
        while True:
            c = await self._readn(1)
            if c == b"#": break
            body += c
        await self._readn(2)
        if self.ack: await self.svc.sendall(b"+")
        return body.decode(errors="replace")
    async def start_noack(self):
        r = await self.send("QStartNoAckMode"); self.ack = False; return r

async def handle_plan(g, addr, size):
    mem = await g.send(f"m{addr:x},{size}")
    if mem.startswith("E"): print("plan read failed:", mem); return False
    b = bytes.fromhex(mem); off = [0]
    def u32():
        v = int.from_bytes(b[off[0]:off[0]+4], "little"); off[0]+=4; return v
    def u64():
        v = int.from_bytes(b[off[0]:off[0]+8], "little"); off[0]+=8; return v
    n = u32(); print(f"page plan: {n} block(s), {size} bytes")
    if n == 0: return True
    writes = 0
    for _ in range(n):
        start = u64(); count = u32(); j = 0
        while j < count:
            addr2 = start + j*PAGE_SIZE + PAGE_SIZE - 1
            wc = min(2, count - j)
            pay = f"{b[off[0]]:02x}"; off[0]+=1
            if wc == 2: pay += f"{b[off[0]]:02x}"; off[0]+=1
            resp = await g.send(f"M{addr2:x},{wc}:{pay}")
            if resp != "OK": print(f"M fail @{addr2:#x}: {resp}"); return False
            writes += 1; j += 2
    print(f"  applied {writes} write(s)"); return True

async def main(host, port, target):
    rsd = RemoteServiceDiscoveryService((host, port))
    await rsd.connect()
    print("RSD connected:", rsd.product_version)
    svc = await rsd.start_lockdown_developer_service(DEBUGPROXY)
    g = AGDB(svc)
    print("noack:", await g.start_noack())
    if target.isdigit():
        r = await g.send(f"vAttach;{int(target):x}"); print(f"vAttach -> {r[:80]}")
    else:
        print(f"vAttachWait {target!r} (launch the app now)...")
        r = await g.send(f"vAttachWait;{target.encode().hex()}"); print(f"vAttachWait -> {r[:80]}")
    if not r.startswith("T"): print("attach failed:", r); return

    plan_count = 0
    while True:
        stop = await g.send("c")
        if not stop.startswith("T"): print("stopped/exited:", stop); break
        m = re.search(r"thread:([0-9a-f]+);", stop); tid = m.group(1) if m else None
        if not tid: print("no tid:", stop); continue
        await g.send(f"Hg{tid}")
        pc = le(await g.send("p20"))
        iu = int.from_bytes(bytes.fromhex(await g.send(f"m{pc:x},4")), "little")
        if (iu & BRK_MASK) != BRK_BASE:
            sig = stop[1:3]; print(f"non-brk stop instr={iu:#x} sig=0x{sig}; forward")
            await g.send(f"vCont;C{sig}:{tid}"); continue
        imm = (iu >> 5) & 0xFFFF
        if imm != FRIDA_BRK_IMM:
            print(f"brk #{imm:#x} not ours; step over"); await g.send(f"P20={le16(pc+4)};thread:{tid};"); continue
        x1 = le(await g.send("p1")); x2 = le(await g.send("p2")); x3 = le(await g.send("p3"))
        if x1 != MAGIC or x2 != MAGIC:
            print(f"brk 0x539 x1={x1} x2={x2}; step over"); await g.send(f"P20={le16(pc+4)};thread:{tid};"); continue
        await g.send(f"P20={le16(pc+4)};thread:{tid};")
        if x3 == 3:
            size = le(await g.send("p4")); addr = le(await g.send("p5"))
            ok = await handle_plan(g, addr, size)
            await g.send(f"P0={le16(0x1337)};thread:{tid};")
            plan_count += 1; print(f"plan #{plan_count} {'ok' if ok else 'FAILED'}")
        elif x3 == 1: print("RESUME")
        elif x3 == 2: print("DETACH requested; staying attached")
        else: print(f"unknown action x3={x3}")

if __name__ == "__main__":
    host, port, target = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    asyncio.run(main(host, port, target))
