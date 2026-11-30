    .text
    .globl _caller
_caller:
    pushl $99
    pushl $8
    pushl $7
    call .Ladd_std
    addl (%esp), %eax
    addl $4, %esp
    ret

    .globl _add_std
_add_std:
.Ladd_std:
    movl 4(%esp), %eax
    addl 8(%esp), %eax
    ret $8
