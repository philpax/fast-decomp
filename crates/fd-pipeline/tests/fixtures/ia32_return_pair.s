.text
.macro function name
.globl \name
.type \name, @function
\name:
.endm
.macro end name
.size \name, .-\name
.endm

function load_words
    mov 4(%esp), %eax
    mov 8(%esp), %edx
    ret
end load_words

function forward_words
    push 8(%esp)
    push 8(%esp)
    call load_words
    add $8, %esp
    ret
end forward_words

function tail_words
    jmp load_words
end tail_words

function use_both_words
    push $5
    push $7
    call forward_words
    add $8, %esp
    add %edx, %eax
    ret
end use_both_words

function use_low_word
    push $5
    push $7
    call load_words
    add $8, %esp
    add $1, %eax
    ret
end use_low_word

function constant_words
    mov $7, %eax
    mov $0x80000005, %edx
    ret
end constant_words

function forward_constant_words
    call constant_words
    ret
end forward_constant_words

function use_high_word
    call forward_constant_words
    mov %edx, %eax
    xor $5, %eax
    ret
end use_high_word

function other_forward_words
    call constant_words
    ret
end other_forward_words

function use_low_of_other
    call other_forward_words
    add $1, %eax
    ret
end use_low_of_other

function scratch_high_word
    mov 4(%esp), %edx
    xor $0x80000000, %edx
    mov $19, %eax
    ret
end scratch_high_word
