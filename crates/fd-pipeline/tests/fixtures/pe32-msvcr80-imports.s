# PE32 resolver fixtures; imports are never executed. Rebuild in a scratch directory:
#   zig cc -target x86-windows-gnu -c pe32-msvcr80-imports.s -o callers.obj
#   lld=$(rustc --print target-libdir)/../bin/rust-lld
#   for dll in MSVCR80.dll foreign-crt.dll; do
#       printf 'LIBRARY %s\nEXPORTS\n  _snprintf\n  sprintf\n  vsprintf_s\n  memset\n' "$dll" > crt.def
#       "$lld" -flavor link /lib /machine:x86 /def:crt.def /out:crt.lib
#       "$lld" -flavor link /machine:x86 /subsystem:console /entry:slot_snprintf \
#           /export:slot_snprintf /export:slot_sprintf /export:slot_vsprintf_s /export:thunk_memset_caller \
#           /export:slot_sprintf_extra_word /export:slot_sprintf_wrong_slot /export:slot_sprintf_wide \
#           /export:slot_sprintf_writable /export:slot_sprintf_join \
#           /safeseh:no /timestamp:0 /noimplib /out:pe32-crt-imports-${dll%.dll}.exe callers.obj crt.lib
#   done
        .intel_syntax noprefix
        .text
        .globl _slot_snprintf
_slot_snprintf:
        mov     eax, [esp + 4]
        push    ebx
        push    ebp
        push    esi
        push    edi
        push    eax
        .byte   0x68 # push imm32 with a COFF address relocation
        .long   fmt_string
        mov     edi, ecx
        push    32
        push    edi
        call    dword ptr [__imp___snprintf]
        mov     esi, [esp + 40] # Second incoming word, before the caller cleanup.
        mov     ebx, [esp + 44] # Third incoming word.
        add     esp, 16
        add     eax, esi
        add     eax, ebx
        pop     edi
        pop     esi
        pop     ebp
        pop     ebx
        ret     12

        .globl _slot_sprintf
_slot_sprintf:
        push    ebp
        mov     ebp, esp
        sub     esp, 16
        push    dword ptr [ebp + 8]
        lea     eax, [ebp - 16]
        .byte   0x68
        .long   fmt_int
        push    eax
        call    dword ptr [__imp__sprintf]
        add     esp, 12
        add     eax, [ebp + 12]
        mov     esp, ebp
        pop     ebp
        ret     8

        .globl _slot_vsprintf_s
_slot_vsprintf_s:
        mov     ecx, [esp + 8]
        mov     edx, [esp + 4]
        lea     eax, [esp + 12]
        push    eax
        push    ecx
        push    64
        push    edx
        call    dword ptr [__imp__vsprintf_s]
        add     esp, 16
        ret

        .globl _thunk_memset_caller
_thunk_memset_caller:
        push    dword ptr [esp + 12] # Count.
        push    dword ptr [esp + 12] # Fill byte, passed as an int.
        push    dword ptr [esp + 12] # Destination.
        call    _thunk_memset
        add     esp, 12
        ret

_thunk_memset:
        jmp     dword ptr [__imp__memset]

        .macro  push_va address
        .byte   0x68
        .long   \address
        .endm

        .globl _slot_sprintf_extra_word
_slot_sprintf_extra_word:
        mov     eax, [esp + 4]
        push    91 # Live across the call, but not a variadic operand.
        push    42
        push_va fmt_int
        push    eax
        mov     ecx, 17
        mov     edx, 18
        call    dword ptr [__imp__sprintf]
        add     eax, [esp + 12]
        add     esp, 16
        ret

        .globl _slot_sprintf_wrong_slot
_slot_sprintf_wrong_slot:
        mov     eax, [esp + 4]
        push_va fmt_int # A valid format VA in the variadic area does not describe the call.
        push_va fmt_int
        push    eax
        mov     [esp + 4], ecx # The last store to the real format slot is nonconstant.
        mov     ecx, 17
        mov     edx, 18
        call    dword ptr [__imp__sprintf]
        add     esp, 12
        ret

        .globl _slot_sprintf_wide
_slot_sprintf_wide:
        mov     eax, [esp + 4]
        push    0
        push    43
        push    42
        push_va fmt_wide
        push    eax
        call    dword ptr [__imp__sprintf]
        add     esp, 20
        ret

        .globl _slot_sprintf_writable
_slot_sprintf_writable:
        mov     eax, [esp + 4]
        push    42
        push_va fmt_writable
        push    eax
        call    dword ptr [__imp__sprintf]
        add     esp, 12
        ret

        .globl _slot_sprintf_join
_slot_sprintf_join:
        mov     eax, [esp + 4]
        push    42
        push_va fmt_int
        test    ecx, ecx
        jz      1f
        .byte   0xc7, 0x04, 0x24 # mov dword ptr [esp], imm32 with a COFF address relocation
        .long   fmt_string
1:
        push    eax
        call    dword ptr [__imp__sprintf]
        add     esp, 12
        ret

        .section .rdata,"dr"
fmt_string:
        .asciz "%s"
fmt_int:
        .asciz "%d"
fmt_wide:
        .asciz "%d %I64d"

        .data
fmt_writable:
        .asciz "%d"
