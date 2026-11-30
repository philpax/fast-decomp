.text
.globl witness_word
.type witness_word, @function
witness_word:
    push %ebp
    mov %esp, %ebp
    cmpl $0, (%eax)
    jne 1f
    call *4(%eax)
    mov %eax, %ebp
1:
    mov 8(%ebp), %eax
    pop %ebp
    ret $4
.size witness_word, .-witness_word

.globl call_witness
.type call_witness, @function
call_witness:
    mov 4(%esp), %eax
    mov $0x34, %ebp
    push $0x78
    call witness_word
    xor $1, %eax
    ret
.size call_witness, .-call_witness

.section .note.GNU-stack,"",@progbits
