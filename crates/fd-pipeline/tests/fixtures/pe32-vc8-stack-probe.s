# Synthetic PE32 fixture for ia32_vc8_stack_probe.rs, no CRT:
#   zig cc -target x86-windows-gnu -c pe32-vc8-stack-probe.s -o probe.obj
#   lld=$(rustc --print target-libdir)/../bin/rust-lld
#   "$lld" -flavor link /machine:x86 /subsystem:console /entry:fixed /export:fixed \
#       /export:dynamic /export:probe /safeseh:no /timestamp:0 /noimplib \
#       /out:pe32-vc8-stack-probe.exe probe.obj
        .intel_syntax noprefix
        .text
        .globl _fixed, _dynamic, _probe
_fixed:
        push    0x11223344          # Not an argument to the probe.
        mov     eax, 0x2728
        call    .Lprobe
        mov     eax, [esp + 0x2730] # Would be [entry ESP + 4] on normal Win32 stack.
        add     esp, 0x272c
        ret
        .p2align 4, 0xcc
_dynamic:
        push    ebp
        mov     ebp, esp
        mov     eax, [ebp + 8]
        call    .Lprobe
        mov     eax, ecx            # Same ECX as before the call.
        mov     esp, ebp
        pop     ebp
        ret
        .p2align 4, 0xcc
_probe:
.Lprobe:
        push    ecx
        lea     ecx, [esp + 4]
        .byte   0x2b, 0xc8          # sub ecx, eax
        .byte   0x1b, 0xc0          # sbb eax, eax
        not     eax
        .byte   0x23, 0xc8          # and ecx, eax
        .byte   0x8b, 0xc4          # mov eax, esp
        and     eax, 0xfffff000
.Lcheck:
        .byte   0x3b, 0xc8          # cmp ecx, eax
        jb      .Lpage
        .byte   0x8b, 0xc1          # mov eax, ecx
        pop     ecx
        xchg    eax, esp
        mov     eax, [eax]
        mov     [esp], eax
        ret
.Lpage:
        sub     eax, 0x1000
        test    [eax], eax
        jmp     .Lcheck
        int3
