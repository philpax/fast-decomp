# PE32 register-IAT fixture: link both DLL identities without executing either image.
#   zig cc -target x86-windows-gnu -c pe32-iat-register.s -o register.obj
#   lld=$(rustc --print target-libdir)/../bin/rust-lld
#   for dll in MSVCR80 untrusted; do
#       printf 'LIBRARY %s.dll\nEXPORTS\n  _invalid_parameter_noinfo\n  _other\n  _decode_pointer\n  _encode_pointer\n  _lock\n  __dllonexit\n' "$dll" > "$dll.def"
#       "$lld" -flavor link /lib /machine:x86 /def:"$dll.def" /out:"$dll.lib"
#       "$lld" -flavor link /machine:x86 /subsystem:console /entry:iat_branch \
#           /export:iat_branch /export:iat_copy /export:iat_partial /export:iat_implicit \
#           /export:iat_unknown_call /export:iat_join /export:iat_unknown_jump \
#           /export:iat_non_iat /export:iat_shared_load /export:iat_shared_enter \
#           /export:iat_preserved_joins /export:iat_conflicting_import /export:iat_unknown_intervening_call \
#           /export:iat_volatile_call /export:iat_overlap /export:iat_overlap_enter \
#           /export:iat_registration /export:iat_clobbering_thunk_caller \
#           /safeseh:no /timestamp:0 /noimplib /out:"pe32-iat-register-$dll.exe" register.obj "$dll.lib"
#   done
        .intel_syntax noprefix
        .text
        .globl _iat_branch
_iat_branch:
        push    ebp
        mov     ebp, [__imp___invalid_parameter_noinfo]
        test    eax, eax
        jz      .Lreturn
        call    ebp
.Lreturn:
        mov     eax, [esp + 8]
        pop     ebp
        ret
        int3

        .globl _iat_copy
_iat_copy:
        mov     eax, [__imp___invalid_parameter_noinfo]
        mov     ecx, eax
        xor     eax, eax
        call    ecx
        ret
        int3

        .globl _iat_partial
_iat_partial:
        mov     eax, [__imp___invalid_parameter_noinfo]
        mov     ah, 1
        call    eax
        ret
        int3

        .globl _iat_implicit
_iat_implicit:
        mov     edx, [__imp___invalid_parameter_noinfo]
        mul     ecx     # Implicit EDX:EAX write.
        call    edx
        ret
        int3

        .globl _iat_unknown_call
_iat_unknown_call:
        push    ebp
        mov     ebp, [__imp___invalid_parameter_noinfo]
        call    .Lclobber_ebp
        call    ebp
        pop     ebp
        ret
        int3
.Lclobber_ebp:
        mov     ebp, eax
        ret
        int3

        .globl _iat_join
_iat_join:
        test    eax, eax
        jz      .Ljoin
        mov     eax, [__imp___invalid_parameter_noinfo]
.Ljoin:
        call    eax
        ret
        int3

        .globl _iat_unknown_jump
_iat_unknown_jump:
        push    ebp
        test    ecx, ecx
        jnz     .Ljump
        mov     ebp, [__imp___invalid_parameter_noinfo]
        call    ebp
        pop     ebp
        ret
.Ljump:
        jmp     ecx
        int3

        .globl _iat_non_iat
_iat_non_iat:
        mov     eax, [.Lpointer]
        call    eax
        ret
        int3

        .globl _iat_shared_load
_iat_shared_load:
        mov     eax, [__imp___invalid_parameter_noinfo]
.Lshared_call:
        call    eax
        ret
        int3

        .globl _iat_shared_enter
_iat_shared_enter:
        jmp     .Lshared_call

        .globl _iat_preserved_joins
_iat_preserved_joins:
        push    ebp
        mov     ebp, [__imp___invalid_parameter_noinfo]
        test    eax, eax
        jz      .Lfirst_join
        call    ebp
.Lfirst_join:
        test    ecx, ecx
        jz      .Lsecond_join
        call    ebp
.Lsecond_join:
        call    ebp
        pop     ebp
        ret
        int3

        .globl _iat_conflicting_import
_iat_conflicting_import:
        push    ebp
        mov     ebp, [__imp___invalid_parameter_noinfo]
        test    eax, eax
        jz      .Lconflict_join
        mov     ebp, [__imp___other]
        jmp     .Lconflict_late
.Lconflict_join:
        call    ebp
        pop     ebp
        ret
.Lconflict_late:
        jmp     .Lconflict_join
        int3

        .globl _iat_unknown_intervening_call
_iat_unknown_intervening_call:
        push    ebp
        mov     ebp, [__imp___invalid_parameter_noinfo]
        call    ebp
        test    ecx, ecx
        jz      .Lunknown_join
        call    eax
.Lunknown_join:
        call    ebp
        pop     ebp
        ret
        int3

        .globl _iat_volatile_call
_iat_volatile_call:
        mov     eax, [__imp___invalid_parameter_noinfo]
        call    eax
        call    eax
        ret
        int3

        .globl _iat_overlap
_iat_overlap:
        mov     eax, [__imp___invalid_parameter_noinfo]
        call    eax
.Lprefixed_call:
        .byte   0x2e  # CS prefix is immaterial to a register call but changes its boundary.
        call    ecx
        ret
        int3

        .globl _iat_overlap_enter
_iat_overlap_enter:
        jmp     .Lprefixed_call + 1

        .globl _iat_registration
_iat_registration:
        push    esi
        mov     esi, [__imp___decode_pointer]
        push    0
        call    esi
        add     esp, 4
        test    eax, eax
        jz      .Lregistration_return
        push    8
        call    .Llock_thunk
        add     esp, 4
        push    0
        call    esi
        push    0
        call    esi
        add     esp, 8
        mov     esi, [__imp___encode_pointer]
        push    eax
        call    esi
        add     esp, 4
        push    0
        push    0
        push    eax
        call    .Ldllonexit_thunk
        push    eax
        call    esi
        push    eax
        call    esi
        add     esp, 20
.Lregistration_return:
        pop     esi
        ret
        int3
.Llock_thunk:
        jmp     dword ptr [__imp___lock]
.Ldllonexit_thunk:
        jmp     dword ptr [__imp____dllonexit]

        .globl _iat_clobbering_thunk_caller
_iat_clobbering_thunk_caller:
        push    esi
        mov     esi, [__imp___decode_pointer]
        push    8
        call    .Lclobbering_thunk
        add     esp, 4
        push    0
        call    esi
        add     esp, 4
        pop     esi
        ret
        int3
.Lclobbering_thunk:
        xor     esi, esi
        jmp     dword ptr [__imp___lock]

        .section .rdata,"dr"
.Lpointer:
        .long .Lclobber_ebp
