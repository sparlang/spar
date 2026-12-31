# Historical Archive Only — Do Not Modify

`stage0/` contains the retired C11 bootstrap compiler originally used to bring up Spar's self-hosted compiler.

**Do not edit, build, or invoke files in this directory.**

Today, Spar compiles 100% from pure Spar ([`stage1/spar1.spar`](../stage1/spar1.spar) -> `bin/spar`) via `make bootstrap` with **zero C compiler, zero `libc`, and zero LLVM dependencies**, verified by an exact 3-stage bit-for-bit fixed point.

- For architecture details, see [docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md).
- For rebuilding the compiler or cross-compiling platform seeds, see [CONTRIBUTING.md](../CONTRIBUTING.md) and [docs/PLATFORM_BRINGUP.md](../docs/PLATFORM_BRINGUP.md).
