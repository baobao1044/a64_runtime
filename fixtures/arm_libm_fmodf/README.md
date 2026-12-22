# Owned AArch64 fmodf calling convention

Clang independently emits both actual S-register operands and the S0 return
consumer for `float fmodf(float, float)`, following
[Arm's AAPCS64](https://github.com/ARM-software/abi-aa/blob/main/aapcs64/aapcs64.rst).
The volatile operand loads and the ordinary PLT calls are checked after
compilation. W0/W1 deliberately hold the unrelated bit patterns for 13 and 6;
the stock modeled GPR route returns 1. Inputs for the normal FP route are
finite; exact binary-fraction and signed-zero expectations follow the
[libm remainder definition](https://sourceware.org/glibc/manual/html_node/Remainder-Functions.html).
The same ELF also passes a first S0 result into a second call with a fresh S1.

The before witness runs a disposable checkout of the exact public Wave 68
runtime with only an ephemeral unit-test observer. The existing `sinf` opt-in
provides a genuine FP bank but does not change how `fmodf` is dispatched.
The observer is removed after the run. No default ABI, APK admission,
floating-point environment or other math operation is changed in this
baseline test. No APK, device, GPU, exception-flag or errno claims are made.

The runtime initially left the standard caller's S0 unchanged (11.5 rather
than 3.5, and 15.5 rather than 1.5 through two calls), while the original
W0/W1 gateway returned 1 from its sentinels. Both platforms measured this
on the unchanged source in the [first baseline run](https://github.com/baobao1044/a64_runtime/actions/runs/51025798857).

The new explicit owned `link_with_aapcs64_fmodf` constructor enables only
this import's S0/S1 input and S0 result. Its original remainder calculation,
default GPR convention, sinf opt-in and GLES conventions are unchanged.
The before and after test uses the same pinned ELF on each host. It also
runs the independent original sinf and GLES positive controls, and checks
that selecting fmodf does not switch their legacy conventions. This is
not a general libm ABI, domain/errno or floating-point environment feature.
