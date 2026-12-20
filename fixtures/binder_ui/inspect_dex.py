"""Small offline disassembly oracle for the owned D8 artifact, not a DEX VM."""
import hashlib
import json
import struct
import zlib


def inspect(d):
    def get(fmt, p):
        return struct.unpack_from("<" + fmt, d, p)
    def check(cond, msg):
        if not cond:
            raise ValueError(msg)
    check(d[:8] == b"dex\n035\0" and get("I", 32)[0] == len(d)
          and d[12:32] == hashlib.sha1(d[32:]).digest()
          and get("I", 8)[0] == zlib.adler32(d[12:]), "unexpected DEX format/checksum")
    def leb(p):
        v = 0
        for j in range(5):
            b = d[p+j]
            v |= (b & 127) << (7*j)
            if b < 128:
                return v, p+j+1
        raise ValueError("unsupported ULEB128")
    def table(p, fmt):
        n, off = get("II", p)
        return [get(fmt, off+i*struct.calcsize("<"+fmt)) for i in range(n)]
    def string(off):
        _, p = leb(off)
        return d[p:d.index(0, p)].decode("ascii")
    s = [string(o) for o, in table(56, "I")]
    t = [s[i] for i, in table(64, "I")]
    def args(off):
        return "".join(t[i] for i in get(str(get("I", off)[0])+"H", off+4)) if off else ""
    ps = ["("+args(o)+")"+t[r] for _,r,o in table(72, "III")]
    fs = [f"{t[c]}->{s[n]}:{t[v]}" for c,v,n in table(80,"HHI")]
    ms = [t[c]+"->"+s[n]+ps[p] for c,p,n in table(88,"HHI")]
    def signed(x, bits):
        return x - (1 << bits) if x & (1 << (bits-1)) else x
    def pretty(pc,w):
        h = w[pc]; op = h & 255; a = h >> 8
        v = lambda i: "v" + str(i)
        simple = {0x0a:"move-result",0x0b:"move-result-wide",0x0c:"move-result-object",
                  0x0d:"move-exception",0x0f:"return",0x11:"return-object",0x27:"throw"}
        if op == 0x0e: return 1, "return-void"
        if op in simple: return 1, simple[op]+" "+v(a)
        if op == 0x12: return 1, f"const/4 {v(a&15)}, #{signed(a>>4,4)}"
        if op == 0x13: return 2, f"const/16 {v(a)}, #{signed(w[pc+1],16)}"
        if op == 0x14: return 3, f"const {v(a)}, #0x{(w[pc+1] | w[pc+2]<<16):08x}"
        if op == 0x1a: return 2, f"const-string {v(a)}, string@{w[pc+1]} {json.dumps(s[w[pc+1]])}"
        if op in (0x1c, 0x22):
            return 2, f"{'const-class' if op == 0x1c else 'new-instance'} {v(a)}, type@{w[pc+1]} {t[w[pc+1]]}"
        if op == 0x28: return 1, f"goto {pc+signed(a,8):04x}"
        if op in (0x32,0x33):
            return 2, f"{'if-eq' if op == 0x32 else 'if-ne'} {v(a&15)}, {v(a>>4)}, {pc+signed(w[pc+1],16):04x}"
        if op in (0x38,0x39):
            return 2, f"{'if-eqz' if op == 0x38 else 'if-nez'} {v(a)}, {pc+signed(w[pc+1],16):04x}"
        field_ops = {0x52:"iget", 0x54:"iget-object", 0x59:"iput", 0x5b:"iput-object"}
        if op in field_ops: return 2, f"{field_ops[op]} {v(a&15)}, {v(a>>4)}, field@{w[pc+1]} {fs[w[pc+1]]}"
        if op == 0x07: return 1, f"move-object {v(a&15)}, {v(a>>4)}"
        if op == 0x90: return 2, f"add-int {v(a)}, {v(w[pc+1]&255)}, {v(w[pc+1]>>8)}"
        if op == 0xb0: return 1, f"add-int/2addr {v(a&15)}, {v(a>>4)}"
        if 0x6e <= op <= 0x72:
            regs = [(w[pc+2] >> (4*k)) & 15 for k in range(4)]+[a&15]
            name = ("virtual","super","direct","static","interface")[op-0x6e]
            return 3, f"invoke-{name} {{{', '.join(map(v,regs[:a>>4]))}}}, method@{w[pc+1]} {ms[w[pc+1]]}"
        if 0x74 <= op <= 0x78:
            base = w[pc+2]; name = ("virtual","super","direct","static","interface")[op-0x74]
            return 3, f"invoke-{name}/range {{{', '.join(map(v,range(base,base+a)))}}}, method@{w[pc+1]} {ms[w[pc+1]]}"
        if op == 0xd8:
            return 2, f"add-int/lit8 {v(a)}, {v(w[pc+1]&255)}, #{signed(w[pc+1]>>8,8)}"
        raise ValueError(f"unsupported fixture opcode 0x{op:02x} at {pc:04x}")

    out, decoded = [], {}
    for c, _, sup, ifaces, _, _, p, _ in table(96,"8I"):
        out.append(f"class {t[c]} extends {t[sup]} implements {args(ifaces) or '(none)'}")
        counts = []
        for _ in range(4):
            n,p = leb(p); counts.append(n)
        for _ in range(sum(counts[:2])):
            _,p=leb(p); _,p=leb(p)
        for count in counts[2:]:
            mid = 0
            for _ in range(count):
                delta,p=leb(p); mid+=delta; flags,p=leb(p); off,p=leb(p)
                r,ins,outs,tries,_,n=get("4H2I",off)
                w=get(str(n)+"H",off+16)
                name=ms[mid]; decoded[name]=w
                out.append(f"method@{mid} {name} (flags={flags:#x}, registers={r}, ins={ins}, outs={outs}, tries={tries})")
                pc=0
                while pc < n:
                    width, label=pretty(pc,w)
                    out.append(f"  {pc:04x}: {' '.join(f'{val:04x}' for val in w[pc:pc+width]):18s} {label}")
                    pc+=width
                check(pc==n, "unaligned instruction stream")
        out.append("")
    pkg="Lcom/example/binderactivity/"
    check(decoded[pkg+"EchoBinder;->mix(I)I"] == (0x00d8,0x0700,0x000f),
          "expected direct signed Java int add")
    check(len(decoded)==13 and pkg+"EchoService;->onBind(Landroid/content/Intent;)Landroid/os/IBinder;" in decoded
          and pkg+"MainActivity;->onCreate(Landroid/os/Bundle;)V" in decoded, "unexpected fixture method set")
    return "\n".join(out)


if __name__ == "__main__":
    import sys, zipfile
    with zipfile.ZipFile(sys.argv[1]) as z:
        print(inspect(z.read("classes.dex")))
