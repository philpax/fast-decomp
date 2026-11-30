.text
.globl prepush_getter
.type prepush_getter, @function
prepush_getter:
    mov $11, %eax
    ret
.size prepush_getter, .-prepush_getter

.globl prepush_consume
.type prepush_consume, @function
prepush_consume:
    mov 4(%esp), %eax
    sub 8(%esp), %eax
    ret $8
.size prepush_consume, .-prepush_consume

.globl prepush_caller
.type prepush_caller, @function
prepush_caller:
    push $42
    push $17
    call prepush_getter
    call prepush_consume
    ret
.size prepush_caller, .-prepush_caller

.section .note.GNU-stack,"",@progbits
