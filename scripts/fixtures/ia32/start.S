    .section .rodata
sample:
    .long 5

    .text
    .globl _start
    .type _start, @function
_start:
#if defined(__i386__)
    andl $-16, %esp
    subl $4, %esp
    pushl $7
    pushl $1
    pushl $sample
    call fold
    addl $16, %esp
    movl %eax, %ebx
    movl $1, %eax
    int $0x80
#elif defined(__x86_64__)
    leaq sample(%rip), %rdi
    movl $1, %esi
    movl $7, %edx
    call fold
    movl %eax, %edi
    movl $60, %eax
    syscall
#endif
    ud2
    .size _start, .-_start
    .section .note.GNU-stack,"",@progbits
