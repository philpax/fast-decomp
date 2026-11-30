# PE32 fixture for ia32_import_cleanup.rs. Assemble with Zig and link without a CRT:
#   zig cc -target x86-windows-gnu -c pe32-import-cleanup.s -o callers.obj
#   lld=$(rustc --print target-libdir)/../bin/rust-lld
#   for kind in ucrt untrusted; do
#       dll=api-ms-win-crt-heap-l1-1-0.dll
#       [ "$kind" = ucrt ] || dll=untrusted.dll
#       printf 'LIBRARY %s\nEXPORTS\n  free\n  malloc\n' "$dll" > imports.def
#       "$lld" -flavor link /lib /machine:x86 /def:imports.def /out:imports.lib
#       "$lld" -flavor link /machine:x86 /subsystem:console /entry:slot_free \
#           /export:slot_free /export:thunk_malloc /safeseh:no /timestamp:0 /noimplib \
#           /out:pe32-import-cleanup-$kind.exe callers.obj imports.lib
#   done
        .intel_syntax noprefix
        .text

# Caller pops the argument, then reads an incoming word from the resumed stack.
        .macro caller name
        .globl  _\name
_\name:
        push    dword ptr [esp + 4]
        .endm

        .macro resume
        add     esp, 4
        mov     eax, [esp + 8]
        ret
        .endm

        caller slot_free
        call    dword ptr [__imp__free]
        resume

        caller thunk_malloc
        call    _malloc
        resume
