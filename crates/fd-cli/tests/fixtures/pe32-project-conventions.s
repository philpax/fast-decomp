# Linked PE32 fixture for win32_project_signatures_through_cli. Build without a CRT:
#   zig cc -target x86-windows-msvc -c pe32-project-conventions.s -o conventions.obj
#   lld=$(rustc --print target-libdir)/../bin/rust-lld
#   "$lld" -flavor link /machine:x86 /subsystem:console /entry:call_entries /safeseh:no /timestamp:0 \
#       /export:c_entry /export:s_entry /export:t_entry /export:f_entry /export:call_entries \
#       /export:zero_entry /export:custom_entry /export:unknown_entry /export:call_unknown /noimplib \
#       /out:pe32-project-conventions.exe conventions.obj
        .text
        .globl _c_entry, _s_entry, _t_entry, _f_entry
_c_entry:
        movl    4(%esp), %eax
        subl    8(%esp), %eax
        ret
_s_entry:
        movl    4(%esp), %eax
        subl    8(%esp), %eax
        ret     $8
_t_entry:
        movl    (%ecx), %eax
        xorl    4(%esp), %eax
        addl    8(%esp), %eax
        ret     $8
_f_entry:
        movl    (%ecx), %eax
        subl    %edx, %eax
        addl    4(%esp), %eax
        ret     $4

        .globl _zero_entry, _custom_entry, _unknown_entry, _call_entries, _call_unknown
_zero_entry:
        movl    $7, %eax
        ret
_custom_entry:
        addl    4(%esp), %eax
        ret     $4
_unknown_entry:
        movl    4(%esp), %eax
        addl    %ecx, %edx
        movl    %edx, (%eax)
        call    *%eax
        ret     $4
_call_unknown:
        pushl   4(%esp)
        movl    $17, %ecx
        movl    $11, %edx
        call    _unknown_entry
        ret
_call_entries:
        pushl   $11
        pushl   $31
        call    _c_entry
        addl    $8, %esp
        pushl   $13
        pushl   $37
        call    _s_entry
        movl    4(%esp), %ecx
        pushl   $17
        pushl   $41
        call    _t_entry
        movl    4(%esp), %ecx
        movl    $23, %edx
        pushl   $43
        call    _f_entry
        call    _zero_entry
        movl    $47, %eax
        pushl   $29
        call    _custom_entry
        ret
