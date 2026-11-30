# Synthetic PE32 fixture; the imports are not executed. Build with Zig and rust-lld:
#   zig cc -target x86-windows-gnu -c pe32-interlocked-increment.s -o increment.obj
#   lld=$(rustc --print target-libdir)/../bin/rust-lld
#   for dll in KERNEL32 foreign-sync; do
#       printf 'LIBRARY %s.dll\nEXPORTS\n  InterlockedIncrement\n' "$dll" > increment.def
#       "$lld" -flavor link /lib /machine:x86 /def:increment.def /out:increment.lib
#       "$lld" -flavor link /machine:x86 /subsystem:console /entry:increment /export:increment \
#           /safeseh:no /timestamp:0 /noimplib /out:pe32-interlocked-increment-$dll.exe increment.obj increment.lib
#   done
        .intel_syntax noprefix
        .text
        .globl _increment
_increment:
        push    dword ptr [esp + 4]
        call    dword ptr [__imp__InterlockedIncrement]
        add     eax, [esp + 8]  # Second incoming word only after the import's purge.
        ret
