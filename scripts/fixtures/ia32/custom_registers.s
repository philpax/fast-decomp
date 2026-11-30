# No convention metadata: the dataflow in the linked code establishes the locations.
    .text
    .globl _regpair
_regpair:
.Lregpair:
    leal 1(%edi), %eax
    leal 1(%esi), %edx
    pushl %eax
    pushl %edx
    call .Lcombine
    addl $8, %esp
    ret
.Lcombine:
    movl 4(%esp), %eax
    movl 8(%esp), %edx
    leal (%eax,%edx,2), %eax
    ret

    .macro wrapper name, immediate
    .globl \name
\name:
    pushl %esi
    pushl %edi
    movl 12(%esp), %esi
    movl $\immediate, %edi
    call .Lregpair
    popl %edi
    popl %esi
    ret
    .endm
    wrapper _wrapone, 17
    wrapper _wraptwo, 29

    .globl _triplet
_triplet:
.Ltriplet:
    testl %eax, %eax
    jz .Lzero
    leal (%esi,%edi,2), %eax
    ret
.Lzero:
    xorl %eax, %eax
    ret

    .globl _tripuse
_tripuse:
    pushl %esi
    pushl %edi
    movl $11, %eax
    movl $13, %esi
    movl $19, %edi
    call .Ltriplet
    popl %edi
    popl %esi
    ret

    .globl _mix
_mix:
.Lmix:
    addl %ecx, %eax
    addl 4(%esp), %eax
    ret

    .globl _mixwrap
_mixwrap:
    movl $23, %ecx
    pushl $31
    call .Lmix  # EAX is forwarded untouched.
    addl $4, %esp
    ret

    .globl _opaque
_opaque:
    pushl %esi
    movl 8(%esp), %esi
    call *%esi  # An unknown stack effect cannot make saved GPRs parameters.
    popl %esi
    ret

    .globl _scratch
_scratch:
    pushl %edi
    movl $37, (%esp)  # EDI stored but overwritten before its slot can be observed.
    movl %esp, %ecx
    call *8(%esp)  # The address escapes, so the stack stores may both remain in IR.
    addl $4, %esp
    ret

    .globl _spill
_spill:
    pushl %edi
    movl (%esp), %eax
    addl $4, %esp
    incl %eax
    ret

    .globl _recur
_recur:
.Lrecur:
    testl %esi, %esi
    je .Lbase
    pushl %esi
    decl %esi
    call .Lrecur  # The recursive edge is lifted without a custom register snapshot.
    popl %esi
    incl %eax
    ret
.Lbase:
    xorl %eax, %eax
    ret
