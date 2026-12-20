"""Read the D8-produced code units, classes and resolved references for 7S."""
import hashlib
import json
import struct
import zlib


def inspect(dex):
    def read(fmt, p):
        return struct.unpack_from("<"+fmt, dex, p)

    def expect(test, message):
        if not test:
            raise ValueError(message)

    expect(dex[:8] == b"dex\n035\0" and read("I", 32)[0] == len(dex)
           and dex[12:32] == hashlib.sha1(dex[32:]).digest()
           and read("I", 8)[0] == zlib.adler32(dex[12:]), "not intact D8 DEX 035")

    def table(off, fmt):
        count, base = read("II", off)
        stride = struct.calcsize("<" + fmt)
        return [read(fmt, base + stride*i) for i in range(count)]

    def leb(p):
        value = 0
        for i in range(5):
            b = dex[p+i]
            value |= (b & 127) << (7*i)
            if not b & 128:
                return value, p+i+1
        raise ValueError("unsupported ULEB128")

    def string(p):
        _, start = leb(p)
        raw = dex[start:dex.index(0, start)].replace(b"\xc0\x80", b"\x00")
        return raw.decode("utf-8", "surrogatepass").encode("utf-16-le", "surrogatepass").decode("utf-16-le")

    strings = [string(p) for p, in table(56,"I")]
    types = [strings[s] for s, in table(64,"I")]

    def args(p):
        if not p:
            return ""
        return "".join(types[i] for i in read(f"{read('I', p)[0]}H", p+4))

    protos = ["("+args(p)+")"+types[t] for _,t,p in table(72,"III")]
    fields = [types[c]+"->"+strings[s]+":"+types[t] for c,t,s in table(80,"HHI")]
    methods = [types[c]+"->"+strings[s]+protos[p] for c,p,s in table(88,"HHI")]

    def signed(n,bits):
        return n - (1 << bits) if n & (1 << (bits-1)) else n

    regs = lambda n: "v" + str(n)
    def pretty(pc, words):
        head = words[pc]
        opcode, a = head & 255, head >> 8
        if opcode in (0x01, 0x07):
            return 1, f"{'move' if opcode == 1 else 'move-object'} v{a&15}, v{a>>4}"
        if opcode in (0x0a,0x0c,0x0f,0x11):
            name = {0x0a:"move-result", 0x0c:"move-result-object", 0x0f:"return", 0x11:"return-object"}[opcode]
            return 1, f"{name} v{a}"
        if opcode == 0x0e: return 1, "return-void"
        if opcode == 0x12: return 1, f"const/4 v{a&15}, #{signed(a>>4,4)}"
        if opcode == 0x13: return 2, f"const/16 v{a}, #{signed(words[pc+1],16)}"
        if opcode == 0x14:
            return 3, f"const v{a}, #0x{(words[pc+1] | words[pc+2]<<16):08x}"
        if opcode in (0x1a, 0x1b):
            idx = words[pc+1] if opcode == 0x1a else words[pc+1] | words[pc+2]<<16
            return (2 if opcode == 0x1a else 3), f"const-string v{a}, string@{idx} {json.dumps(strings[idx],ensure_ascii=False)}"
        if opcode == 0x22: return 2, f"new-instance v{a}, type@{words[pc+1]} {types[words[pc+1]]}"
        names = {0x52:"iget", 0x54:"iget-object", 0x59:"iput", 0x5b:"iput-object"}
        if opcode in names:
            return 2, f"{names[opcode]} v{a&15}, v{a>>4}, field@{words[pc+1]} {fields[words[pc+1]]}"
        if opcode == 0x28: return 1, f"goto {pc+signed(a,8):04x}"
        if 0x32 <= opcode <= 0x37:
            name = ("eq","ne","lt","ge","gt","le")[opcode-0x32]
            return 2, f"if-{name} v{a&15}, v{a>>4}, {pc+signed(words[pc+1],16):04x}"
        if 0x38 <= opcode <= 0x3d:
            name = ("eq","ne","lt","ge","gt","le")[opcode-0x38]
            return 2, f"if-{name}z v{a}, {pc+signed(words[pc+1],16):04x}"
        if 0x6e <= opcode <= 0x72:
            name = ("virtual","super","direct","static","interface")[opcode-0x6e]
            operands = [(words[pc+2] >> (4*i)) & 15 for i in range(4)] + [a&15]
            idx = words[pc+1]
            return 3, f"invoke-{name} {{{','.join(map(regs,operands[:a>>4]))}}}, method@{idx} {methods[idx]}"
        if 0x90 <= opcode <= 0x92:
            name = ("add","sub","mul")[opcode-0x90]
            w = words[pc+1]
            return 2, f"{name}-int v{a}, v{w&255}, v{w>>8}"
        if 0xb0 <= opcode <= 0xb2:
            name = ("add","sub","mul")[opcode-0xb0]
            return 1, f"{name}-int/2addr v{a&15}, v{a>>4}"
        if 0xd8 <= opcode <= 0xda:
            name = ("add","rsub","mul")[opcode-0xd8]
            w = words[pc+1]
            return 2, f"{name}-int/lit8 v{a}, v{w&255}, #{signed(w>>8,8)}"
        raise ValueError(f"unexpected opcode {opcode:#04x} at {pc:04x}")

    result = []
    for c, _, parent, itfs, _, _, p, static_values in table(96,"8I"):
        expect(not static_values, "unexpected static initializers")
        iface = args(itfs)
        expect(iface in ("", "Landroid/view/View$OnClickListener;"), "unexpected interface")
        result.append(f"class {types[c]} extends {types[parent]}" + (f" implements {iface}" if iface else ""))
        counts = []
        for _ in range(4):
            n,p = leb(p)
            counts.append(n)
        expect(counts[0] == 0, "unexpected static fields")
        field_id = 0
        for _ in range(counts[1]):
            delta,p = leb(p)
            field_id += delta
            flags,p = leb(p)
            result.append(f"field@{field_id} {fields[field_id]} (flags={flags:#x})")
        for count in counts[2:]:
            i = 0
            for _ in range(count):
                delta,p = leb(p)
                i += delta
                flags,p = leb(p)
                off,p = leb(p)
                r, ins, outs, tries, _, n = read("4H2I", off)
                expect(tries == 0 and "-><clinit>" not in methods[i], "unsupported exception table or clinit")
                words = read(f"{n}H", off+16)
                result.append(f"method@{i} {methods[i]} (flags={flags:#x}, registers={r}, ins={ins}, outs={outs})")
                pc = 0
                count_ops = 0
                while pc < n:
                    width,label = pretty(pc,words)
                    result.append(f"  {pc:04x}: {' '.join(f'{w:04x}' for w in words[pc:pc+width]):18s} {label}")
                    pc += width
                    count_ops += 1
                result.append(f"  bounds: code_units={n} dalvik_instructions={count_ops}")
                expect(pc == n, "instruction not fully contained in method")
        result.append("")
    return "\n".join(result)


if __name__ == "__main__":
    import sys
    from pathlib import Path
    import zipfile
    path = Path(sys.argv[1])
    if path.suffix == ".dex":
        print(inspect(path.read_bytes()))
    else:
        with zipfile.ZipFile(path) as apk:
            print(inspect(apk.read("classes.dex")))
