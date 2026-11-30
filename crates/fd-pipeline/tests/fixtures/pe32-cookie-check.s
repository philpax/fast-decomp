# PE32 fixture for ia32_cookie_check.rs. Assemble with Zig and link without a CRT:
#   zig cc -target x86-windows-gnu -c pe32-cookie-check.s -o cookie.obj
#   printf 'LIBRARY KERNEL32.dll\nEXPORTS\n  GetCurrentProcess\n  TerminateProcess\n' > kernel.def
#   lld=$(rustc --print target-libdir)/../bin/rust-lld
#   "$lld" -flavor link /lib /machine:x86 /def:kernel.def /out:kernel.lib
#   "$lld" -flavor link /machine:x86 /subsystem:console /entry:checked \
#       /export:checked /export:wrong_cookie /export:returns_on_failure /export:changes_on_pass \
#       /safeseh:no /timestamp:0 /noimplib /out:pe32-cookie-check.exe cookie.obj kernel.lib
        .intel_syntax noprefix
        .text

        .macro caller name, check
        .globl  _\name
_\name:
        push    ebp
        mov     ebp, esp
        mov     eax, [ebp + 8]
        mov     ecx, [ebp + 12]
        mov     edx, [ebp + 16]
        call    \check
        add     eax, ecx
        add     eax, edx
        add     eax, [esp + 20]
        leave
        ret     16
        .endm

        caller checked, .Lcheck
        caller wrong_cookie, .Lwrong_cookie
        caller returns_on_failure, .Lmay_return
        caller changes_on_pass, .Lchange_on_pass

        .macro check cookie, report, mutate=0
        cmp     ecx, dword ptr [\cookie]
        jne     1f
        .if     \mutate
        inc     ecx
        .endif
        rep ret
1:
        jmp     \report
        .endm

.Lcheck:
        check .Lcookie, .Lreport
.Lwrong_cookie:
        check .Lother_word, .Lreport
.Lmay_return:
        check .Lcookie, .Lreport_may_return
.Lchange_on_pass:
        check .Lcookie, .Lreport, 1

.Lreport_may_return:
        test    edx, edx
        jnz     .Lreport
        mov     edx, ecx
        ret
.Lreport:
        test    edx, edx
        jz      .Lterminate
        mov     [.Lsink], edx
.Lterminate:
        push    0xc0000409
        call    dword ptr [__imp__GetCurrentProcess]
        push    eax
        call    dword ptr [__imp__TerminateProcess]
        ret

        .data
.Lcookie:
        .long   0x12345678
.Lother_word:
        .long   0x87654321
.Lsink:
        .long   0

        .section .rdata,"dr"
        .p2align 2
        .globl __load_config_used
__load_config_used:
        .long   0x40
        .zero   0x38
        .long   .Lcookie
