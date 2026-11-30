# PE32 fixtures for ia32_aligned_alloc_and_timing.rs; the imports are not executed.
# Build with Zig and rust-lld (in a scratch directory):
#   zig cc -target x86-windows-gnu -c pe32-aligned-alloc-and-timing.s -o callers.obj
#   lld=$(rustc --print target-libdir)/../bin/rust-lld
#   for variant in trusted foreign; do
#       crt=MSVCR80.dll; kernel=KERNEL32.dll
#       if [ "$variant" = foreign ]; then crt=foreign-crt.dll; kernel=foreign-kernel.dll; fi
#       printf 'LIBRARY %s\nEXPORTS\n  _aligned_malloc\n' "$crt" > crt.def
#       printf 'LIBRARY %s\nEXPORTS\n  QueryPerformanceFrequency\n  QueryPerformanceCounter\n' "$kernel" > kernel.def
#       for imp in crt kernel; do
#           "$lld" -flavor link /lib /machine:x86 /def:$imp.def /out:$imp.lib
#       done
#       "$lld" -flavor link /machine:x86 /subsystem:console /entry:alloc_and_time \
#           /export:alloc_and_time /export:aligned_alloc_leaf /export:timing_leaf \
#           /safeseh:no /timestamp:0 /noimplib /out:pe32-aligned-alloc-and-timing-$variant.exe \
#           callers.obj crt.lib kernel.lib
#   done
        .intel_syntax noprefix
        .text
        .globl _aligned_alloc_leaf
_aligned_alloc_leaf:
        push    esi
        mov     esi, [esp + 8]
        xor     eax, eax
        test    esi, esi
        jz      alloc_done
        push    16
        push    esi
        call    dword ptr [__imp___aligned_malloc]
        add     esp, 8
alloc_done:
        pop     esi
        ret     4

        .globl _timing_leaf
_timing_leaf:
        push    esi
        sub     esp, 8
        mov     esi, esp
        push    esi
        call    dword ptr [__imp__QueryPerformanceFrequency]
        test    eax, eax
        jz      timing_done
        push    esi
        call    dword ptr [__imp__QueryPerformanceCounter]
        add     eax, [esp]
        add     eax, [esp + 16] # First incoming word, read after both API purges.
timing_done:
        add     esp, 8
        pop     esi
        ret     4

        .globl _alloc_and_time
_alloc_and_time:
        push    esi
        push    dword ptr [esp + 8]
        call    _aligned_alloc_leaf
        mov     esi, eax
        push    dword ptr [esp + 12]
        call    _timing_leaf
        add     eax, esi
        pop     esi
        ret
