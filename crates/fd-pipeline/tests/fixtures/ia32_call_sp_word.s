.text
.globl read_top_word
.type read_top_word, @function
read_top_word:
    mov 4(%esp), %eax
    ret
.size read_top_word, .-read_top_word

.globl call_sp_word
.type call_sp_word, @function
# uint32_t call_sp_word(uint32_t *top, uint32_t *alias)
# Switch to the scratch stack. The stores through alias may overwrite each pushed word.
call_sp_word:
    mov %esp, %ecx
    mov 4(%esp), %eax
    mov 8(%esp), %edx
    mov %eax, %esp
    push $17
    movl $23, (%edx)
    call read_top_word
    push $31
    movl $47, -4(%edx)
    call read_top_word
    mov %ecx, %esp
    ret
.size call_sp_word, .-call_sp_word

.globl call_sp_unknown
.type call_sp_unknown, @function
# The same possible overwrite does not prove that the indirect callee takes an operand.
call_sp_unknown:
    push %esi
    mov %esp, %esi
    mov 8(%esp), %eax
    mov 12(%esp), %edx
    mov 16(%esp), %ecx
    mov %eax, %esp
    push $17
    movl $23, (%edx)
    call *%ecx
    mov %esi, %esp
    pop %esi
    ret
.size call_sp_unknown, .-call_sp_unknown

.section .note.GNU-stack,"",@progbits
