.text
.macro function name
.globl \name
.type \name, @function
\name:
.endm
.macro end name
.size \name, .-\name
.endm

function cdecl_target
    mov 4(%esp), %eax
    ret
end cdecl_target

function cdecl_wrapper
    push %ebp
    mov %esp, %ebp
    leave
    jmp cdecl_target
end cdecl_wrapper

function cdecl_caller
    push $7
    push $4
    call cdecl_wrapper
    add $4, %esp
    pop %edx
    add %edx, %eax
    ret
end cdecl_caller

function stdcall_target
    mov 4(%esp), %eax
    add 8(%esp), %eax
    ret $8
end stdcall_target

function stdcall_wrapper
    jmp stdcall_target
end stdcall_wrapper

function agreeing_exits
    mov 4(%esp), %eax
    test %eax, %eax
    je .Lsame_cleanup
    jmp stdcall_wrapper
.Lsame_cleanup:
    ret $8
end agreeing_exits

function stdcall_caller
    push $7
    push $3
    push $4
    call agreeing_exits
    pop %edx
    add %edx, %eax
    ret
end stdcall_caller

function conflicting_exits
    mov 4(%esp), %eax
    test %eax, %eax
    je .Ldifferent_cleanup
    jmp stdcall_wrapper
.Ldifferent_cleanup:
    ret
end conflicting_exits

function unbalanced_tail
    sub $4, %esp
    jmp cdecl_target
end unbalanced_tail

function indirect_tail
    jmp *%eax
end indirect_tail

function cycle_a
    jmp cycle_b
end cycle_a

function cycle_b
    jmp cycle_a
end cycle_b
