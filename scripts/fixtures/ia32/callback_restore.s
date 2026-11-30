# Build with build.sh OUT; copy OUT/pe32-callback-restore.exe to crates/fd-pipeline/tests/fixtures/.
    .text

.Lcallback_worker:
    pushl %esi
    movl 8(%esp), %esi
    testl %esi, %esi
    jz .Lrestore
    pushl $65
    call *%esi
    addl $4, %esp
.Lrestore:
    popl %esi
    ret

.Lchanged_worker:
    pushl %esi
    movl 8(%esp), %esi
    testl %esi, %esi
    jz .Lchanged
    pushl $65
    call *%esi
    addl $4, %esp
.Lchanged:
    popl %ecx
    movl $99, %esi
    ret

.Lframed_worker:
    pushl %ebp
    movl %esp, %ebp
    pushl %esi
    movl 8(%ebp), %esi
    testl %esi, %esi
    jz .Lframed
    pushl $65
    call *%esi
    addl $4, %esp
.Lframed:
    # Anchor the reload, not the final stack pointer.
    movl -4(%ebp), %esi
    movl (%ebp), %ebp
    addl $8, %esp
    ret

    .macro caller name, worker
    .globl \name
\name:
    pushl %ebp
    pushl %esi
    movl %esp, %ebp
    movl 16(%ebp), %esi
    incl %esi
    pushl 12(%ebp)
    call \worker
    movl 20(%ebp), %eax
    movl %esi, (%eax)
    movl %ebp, %esp
    popl %esi
    popl %ebp
    ret
    .endm

    caller _caller, .Lcallback_worker
    caller _changed, .Lchanged_worker
    caller _framed, .Lframed_worker
