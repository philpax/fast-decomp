/* Link with cc -m32 -x assembler-with-cpp -shared -nostdlib -Wl,-Bsymbolic.
   Use -m64 for the SSE return control. The fixtures need not be executed natively. */
.text
#if defined(__i386__)
.globl spill_return
.type spill_return,@function
spill_return:
    mov 4(%esp), %ecx
    sub $4, %esp
    movaps (%ecx), %xmm0
    movss %xmm0, (%esp)
    flds (%esp)
    add $4, %esp
    ret
.size spill_return, .-spill_return

.globl scratch_pop
.type scratch_pop,@function
scratch_pop:
    mov 4(%esp), %ecx
    flds (%ecx)
    fstp %st(0)
    ret
.size scratch_pop, .-scratch_pop

.globl mixed_return
.type mixed_return,@function
mixed_return:
    mov 4(%esp), %ecx
    cmpl $0, (%ecx)
    je .Lleave
    fldz
    ret
.Lleave:
    ret
.size mixed_return, .-mixed_return

.globl observe_status
.type observe_status,@function
observe_status:
    pushl 4(%esp)
    call spill_return
    fnstsw %ax
    add $4, %esp
    movzwl %ax, %eax
    ret
.size observe_status, .-observe_status

.globl consume_return
.type consume_return,@function
consume_return:
    pushl 4(%esp)
    call spill_return
    fstps (%esp)
    popl %eax
    ret
.size consume_return, .-consume_return

.globl store_after_scratch
.type store_after_scratch,@function
store_after_scratch:
    pushl 4(%esp)
    call scratch_pop
    fstps (%esp)
    popl %eax
    ret
.size store_after_scratch, .-store_after_scratch
#else
.globl vector_return
.type vector_return,@function
vector_return:
    movss (%rdi), %xmm0
    ret
.size vector_return, .-vector_return
#endif
.section .note.GNU-stack,"",@progbits
