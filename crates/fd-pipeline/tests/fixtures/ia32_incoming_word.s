.text
.globl rewrite_incoming_word
.type rewrite_incoming_word, @function
# uint32_t rewrite_incoming_word(uint32_t *slot, uint32_t mask)
# Return the old word and XOR the slot with mask. Use and restore ESI.
rewrite_incoming_word:
    push %esi
    mov 8(%esp), %ecx
    mov (%ecx), %eax
    mov 12(%esp), %esi
    xor %eax, %esi
    mov %esi, (%ecx)
    pop %esi
    ret
.size rewrite_incoming_word, .-rewrite_incoming_word

.globl addressed_incoming_word
.type addressed_incoming_word, @function
# uint32_t addressed_incoming_word(uint32_t mask, uint32_t word)
# Never load word directly: both calls receive its address. Keep the first result in ESI
# across the second call, which returns the updated word without changing it.
addressed_incoming_word:
    push %esi
    push 8(%esp)
    lea 16(%esp), %eax
    push %eax
    call rewrite_incoming_word
    add $8, %esp
    mov %eax, %esi
    push $0
    lea 16(%esp), %eax
    push %eax
    call rewrite_incoming_word
    add $8, %esp
    add %esi, %eax
    pop %esi
    ret
.size addressed_incoming_word, .-addressed_incoming_word

.section .note.GNU-stack,"",@progbits
