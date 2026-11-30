/* Freestanding i386, no headers or target runtime needed. */
#define NOINLINE __attribute__((noinline))

struct triple { unsigned x, y, z; };

NOINLINE struct triple aggregate_result(void) {
    return (struct triple){3, 5, 7};
}

/* The explicit buffer and its return have the same physical interface as the hidden result. */
NOINLINE __attribute__((stdcall)) struct triple *explicit_buffer(struct triple *dst) {
    *dst = (struct triple){3, 5, 7};
    return dst;
}

NOINLINE unsigned *in_place_buffer(unsigned *dst) {
    *dst += 5;
    return dst;
}

NOINLINE unsigned *unwritten_path(unsigned *dst, unsigned flag) {
    if (flag) *dst = 3;
    return dst;
}

NOINLINE unsigned *written_on_both_paths(unsigned *dst, unsigned flag) {
    if (flag) *(volatile unsigned *)dst = 3;
    else *(volatile unsigned *)(dst + 1) = 5;
    return dst;
}

NOINLINE unsigned *return_offset(unsigned *dst) {
    *dst = 3;
    return dst + 1;
}

NOINLINE unsigned *write_to_other(unsigned *dst, unsigned *other) {
    *other = 3;
    return dst;
}

NOINLINE unsigned *return_other_on_one_path(unsigned *dst, unsigned *other, unsigned flag) {
    *dst = 3;
    return flag ? dst : other;
}

NOINLINE unsigned *return_replaced_slot(unsigned *dst, unsigned *other) {
    unsigned *volatile *slot = &dst;
    *slot = other;
    unsigned *p = *slot;
    *p = 3;
    return p;
}

/* The stores precede a calling-convention-unknown indirect call. The original pointer survives
   in a callee-saved register and is copied back to EAX. */
NOINLINE struct triple *buffer_across_call(struct triple *dst, void (*callback)(struct triple *)) {
    *dst = (struct triple){3, 5, 7};
    callback(dst);
    return dst;
}

/* The only caller reads the written storage without using EAX. Use assembly so the compiler
   cannot optimize away the return or specialize the convention of the private callee. */
__asm__(
    ".text\n"
    ".type buffer_without_eax_demand,@function\n"
    "buffer_without_eax_demand:\n"
    "mov 4(%esp), %eax\n"
    "movl $3, (%eax)\n"
    "ret\n"
    ".size buffer_without_eax_demand, .-buffer_without_eax_demand\n"
    ".globl use_written_storage\n"
    ".type use_written_storage,@function\n"
    "use_written_storage:\n"
    "pushl 4(%esp)\n"
    "call buffer_without_eax_demand\n"
    "pop %edx\n"
    "mov (%edx), %eax\n"
    "ret\n"
    ".size use_written_storage, .-use_written_storage\n"
);