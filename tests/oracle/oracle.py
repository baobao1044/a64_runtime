from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, __version__
from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X30, UC_ARM64_REG_PC
import subprocess, struct, re, sys, itertools
from collections import Counter

programs = [
 ['ret'],
 ['movz x0,#0xdead,lsl #48','ret'],
 ['add x0,x0,#1','ret'], ['sub x0,x0,#1','ret'],
 ['add x0,x0,#4095,lsl #12','sub x0,x0,#4094,lsl #12','ret'],
 ['movz x0,#3','sub x0,x0,#1','cbnz x0,#-4','ret'],
 ['cbnz x0,#8','movz x0,#99','ret'],
 ['cbnz x0,#0','ret'],
 ['cbnz x0,#8','ret','sub x0,x0,#1','cbnz x0,#-4','ret'],
 ['movz x0,#0','cbnz x0,#-4','sub x0,x0,#1','ret'],
 ['movz x0,#0x1234,lsl #16','add x0,x0,#7','ret'],
 ['movz x0,#0xabcd,lsl #32','sub x0,x0,#4095','ret'],
]
assembly='\n'.join(itertools.chain.from_iterable(programs))+'\n'
m=subprocess.run(['llvm-mc','-triple=aarch64-none-elf','-show-encoding'],input=assembly,text=True,capture_output=True,check=True)
words=[bytes(int(b,16) for b in token.split(',')) for token in re.findall(r'encoding: \[([^\]]+)\]',m.stdout)]
assert len(words)==sum(map(len,programs))
a0, end=0x10000,0x12000
cases=[]; expected=[]; p=0
for program in programs:
 seq=words[p:p+len(program)]; p+=len(program)
 code=b''.join(seq); encoded=' '.join(f'{int.from_bytes(b,"little"):08x}' for b in seq)
 for initial,budget in itertools.product([0,1,2,5,0xffffffffffffffff],[0,1,2,3,4,6,7,8,9,12]):
  if budget:
   uc=Uc(UC_ARCH_ARM64,UC_MODE_ARM)
   uc.mem_map(a0,0x1000); uc.mem_write(a0,code); uc.mem_map(end,0x1000)
   uc.reg_write(UC_ARM64_REG_X0,initial); uc.reg_write(UC_ARM64_REG_X30,end)
   uc.emu_start(a0,end,count=budget)
   result=str(uc.reg_read(UC_ARM64_REG_X0)) if uc.reg_read(UC_ARM64_REG_PC)==end else 'budget'
  else: result='budget'
  cases.append(f'{initial} {budget} {encoded}'); expected.append(result)
r=subprocess.run([sys.argv[1]],input='\n'.join(cases)+'\n',text=True,capture_output=True,check=True)
actual=r.stdout.splitlines()
assert len(actual)==len(expected),(len(actual),len(expected),r.stderr)
for i,(a,b) in enumerate(zip(actual,expected)):
 assert a==b,(cases[i],a,b)
print(f'{len(actual)} cases across {len(programs)} LLVM-assembled kernels: Unicorn {__version__}, Rust interpreter, and native Win64 agree exactly. {expected.count("budget")} budget; {len(expected)-expected.count("budget")} returned.')
