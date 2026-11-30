# PE32 static fixture for ia32_split_frame.rs. Assemble and link without a CRT:
#   zig cc -target x86-windows-gnu -c pe32-split-frame.s -o split-frame.obj
#   lld=$(rustc --print target-libdir)/../bin/rust-lld
#   "$lld" -flavor link /machine:x86 /subsystem:console /entry:caller /export:caller \
#       /export:plain_zero /export:reads_one /export:shifted_return /export:unknown_callback \
#       /export:multi_block /export:multi_opaque /export:unframed_entry /export:alternate_return \
#       /export:frame_on /export:frame_off /safeseh:no /timestamp:0 /noimplib \
#       /out:pe32-split-frame.exe split-frame.obj
        .intel_syntax noprefix
        .text

        .macro enter size
        push    \size
        .byte   0x68                 # push scope (imm32 relocation)
        .long   .Lscope
        call    _frame_on
        .endm

        .globl  _plain_zero, _reads_one, _shifted_return, _unknown_callback, _caller
_plain_zero:
        enter   0x20
        mov     eax, esp              # At first continuation: S-0x44, not S-8.
        call    _frame_off
        ret
_reads_one:
        enter   0x10
        mov     eax, [ebp + 8]        # Reads [S+4] although the caller pops it.
        call    _frame_off
        ret
_shifted_return:
        enter   0x20
        mov     eax, 17
        call    .Lframe_off_shifted
        ret
_unknown_callback:
        enter   0x20
        call    edx
        call    _frame_off
        ret
_caller:
        push    0x13572468
        call    _reads_one
        add     esp, 4
        ret

        .globl  _multi_block, _multi_opaque, _unframed_entry, _alternate_return
_multi_block:
        enter   0x20
        test    edx, edx
        je      .Lread
        mov     eax, esp
        jmp     .Lmulti_leave
.Lread:
        mov     eax, [ebp + 8]
.Lmulti_leave:
        call    _frame_off
        ret     4
_multi_opaque:
        enter   0x20
        mov     eax, [ebp + 8]
        test    edx, edx
        je      .Lopaque_leave
        call    edx
.Lopaque_leave:
        call    _frame_off
        ret
_unframed_entry:
        test    edx, edx
        je      .Lunframed_return
        enter   0x20
        call    _frame_off
.Lunframed_return:
        ret
_alternate_return:
        enter   0x20
        test    edx, edx
        je      .Linline_return
        call    _frame_off
        ret
.Linline_return:
        mov     ecx, [ebp - 16]
        mov     dword ptr fs:[0], ecx
        mov     esp, ebp
        pop     ebp
        ret

        .globl  _frame_on, _frame_off
_frame_on:
        .byte   0x68                 # push handler
        .long   .Lhandler
        push    dword ptr fs:[0]
        mov     eax, [esp + 16]
        mov     [esp + 16], ebp
        lea     ebp, [esp + 16]
        .byte   0x2b, 0xe0           # sub esp, eax (VC8's exact encoding)
        push    ebx
        push    esi
        push    edi
        .byte   0xa1                 # mov eax, [.Lcookie]
        .long   .Lcookie
        xor     [ebp - 4], eax
        .byte   0x33, 0xc5           # xor eax, ebp
        push    eax
        mov     [ebp - 24], esp
        push    dword ptr [ebp - 8]
        mov     eax, [ebp - 4]
        mov     dword ptr [ebp - 4], -2
        mov     [ebp - 8], eax
        lea     eax, [ebp - 16]
        .byte   0x64, 0xa3           # mov fs:[0], eax
        .long   0
        ret

        .macro restore
        mov     ecx, [ebp - 16]
        mov     dword ptr fs:[0], ecx
        pop     ecx
        pop     edi
        pop     edi
        pop     esi
        pop     ebx
        .byte   0x8b, 0xe5           # mov esp, ebp
        pop     ebp
        .endm
_frame_off:
        restore
        push    ecx
        ret
.Lframe_off_shifted:
        restore
        # Same helper continuation, but move the real OUTER PC from [S] to [S+4].
        pop     edx
        xchg    [esp], edx
        push    ecx
        ret
.Lhandler:
        int3

        .section .rdata,"dr"
.Lscope:
        .long   -2, 0, -2, 0
        .data
.Lcookie:
        .long   0x78563412
