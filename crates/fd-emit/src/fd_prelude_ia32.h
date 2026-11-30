#ifndef FD_PRELUDE_IA32_H
#define FD_PRELUDE_IA32_H

/* Project an IA-32 pair after evaluating the call once. */
#define __unpack_regs(call, low, high) do { \
    __regs_t __fd_regs = (call); \
    (low) = (__typeof__(low))(uintptr_t)(uint32_t)__fd_regs.reg[0]; \
    (high) = (__typeof__(high))(uintptr_t)(uint32_t)__fd_regs.reg[1]; \
} while (0)

/* Environment primitive: check write permission on all four bytes, even if !commit.
 * On denial, fault without writing any bytes; otherwise write little-endian only if commit.
 * Portable C cannot probe writable memory without touching it. */
void __store_checked_if32(uintptr_t addr, uint32_t value, bool commit);

/* Exact binary80-to-binary32 x87 conversion; returns binary32 bits, new FSW bits,
 * and the destination commit flag (bit 48). No memory or x87 state is accessed. */
uint64_t __x87_store_m32(uint128_t payload, uint16_t control, bool empty) __attribute__((const));

/* Packed FMUL/FADD m32 arithmetic fields (see docs/internals/IR.md).
 * env contains FCW and the empty bit at 16; the helper does not access memory or state. */
uint128_t __x87_mul_m32(uint128_t payload, uint32_t source, uint32_t env) __attribute__((const));
uint128_t __x87_add_m32(uint128_t payload, uint32_t source, uint32_t env) __attribute__((const));

#endif
