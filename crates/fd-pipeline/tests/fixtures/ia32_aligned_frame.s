.text

# MSVC's dual-base prologue: EBX = entry ESP - 4; EBP = (entry ESP - 12) & -16.
.macro aligned_frame name
    .globl \name
    .type \name, @function
\name:
    push %ebx
    mov %esp, %ebx
    sub $8, %esp
    and $-16, %esp
    add $4, %esp
    push %ebp
    mov 4(%ebx), %ebp
    mov %ebp, 4(%esp)
    mov %esp, %ebp
    sub $32, %esp
.endm

.macro aligned_return name
    mov %ebp, %esp
    pop %ebp
    mov %ebx, %esp
    pop %ebx
    ret $4
    .size \name, .-\name
.endm

aligned_frame aligned_leaf
    mov 8(%ebx), %eax
    mov %eax, -4(%ebp)
    movl $19, -8(%ebp)
    mov -4(%ebp), %eax
    add -8(%ebp), %eax
aligned_return aligned_leaf

aligned_frame aligned_clobber
    movl $19, -4(%ebp)
    mov %ebp, %edx
    mov 8(%ebx), %ebp
    mov -4(%ebp), %eax
    mov %edx, %ebp
    xor %edx, %edx
aligned_return aligned_clobber

aligned_frame aligned_escape
    movl $23, -4(%ebp)
    lea -4(%ebp), %eax
    mov 8(%ebx), %ecx
    mov %eax, (%ecx)
    mov -4(%ebp), %eax
aligned_return aligned_escape

aligned_frame aligned_indexed
    movl $29, -8(%ebp)
    movl $31, -4(%ebp)
    mov 8(%ebx), %ecx
    mov -8(%ebp,%ecx,4), %eax
aligned_return aligned_indexed

aligned_frame aligned_overlap
    movl $37, -20(%ebp)
    movl $41, -32(%ebx)
    mov -20(%ebp), %eax
aligned_return aligned_overlap

# Analysis only: an FS read, cookie calculation, effectful unknown call, and GS write.
aligned_frame aligned_effects
    mov %fs:0, %eax
    mov %eax, -4(%ebp)
    mov cookie, %eax
    xor %ebp, %eax
    mov %eax, -8(%ebp)
    push -8(%ebp)
    call *8(%ebx)
    mov -4(%ebp), %eax
    mov %eax, %gs:0
aligned_return aligned_effects

.globl _start
.type _start, @function
_start:
    and $-16, %esp
    mov %esp, %esi
    xor %edi, %edi
1:
    mov %esi, %esp
    sub %edi, %esp
    mov $0x1234, %ebx
    mov $0x5678, %ebp
    push $11
    call aligned_leaf
    cmp $30, %eax
    jne 2f
    cmp $0x1234, %ebx
    jne 2f
    cmp $0x5678, %ebp
    jne 2f
    mov %esi, %edx
    sub %edi, %edx
    cmp %edx, %esp
    jne 2f
    push $cookie+4
    call aligned_clobber
    cmp $43, %eax
    jne 2f
    push $0
    call aligned_indexed
    cmp $29, %eax
    jne 2f
    push $1
    call aligned_indexed
    cmp $31, %eax
    jne 2f
    push $0
    call aligned_overlap
    mov $37, %edx
    cmp $8, %edi
    jne 4f
    mov $41, %edx
4:
    cmp %edx, %eax
    jne 2f
    add $4, %edi
    cmp $16, %edi
    jb 1b
    xor %ebx, %ebx
    jmp 3f
2:
    mov $1, %ebx
3:
    mov $1, %eax
    int $0x80
.size _start, .-_start

.data
cookie:
    .long 43
.section .note.GNU-stack,"",@progbits
