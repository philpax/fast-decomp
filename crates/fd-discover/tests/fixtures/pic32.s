# Freestanding i386 PIC, linked by the ia32_elf32_pic_plt_import test:
#   as --32 pic32.s -o pic32.o
#   ld -m elf_i386 -shared pic32.o -o pic32.so
.text
.globl probe32
.type probe32,@function
probe32:
    pushl %ebx
    call 1f
1:  popl %ebx
    addl $_GLOBAL_OFFSET_TABLE_+(.-1b), %ebx
    call external32@PLT
    popl %ebx
    ret
.size probe32, .-probe32
.section .note.GNU-stack,"",@progbits
