# Synthetic PE32 fixture; the imports are not executed. Build with Zig and rust-lld:
#   zig cc -target x86-windows-gnu -c pe32-string-assign.s -o assign.obj
#   lld=$(rustc --print target-libdir)/../bin/rust-lld
#   for dll in MSVCP80 foreign-cpp; do
#       printf 'LIBRARY %s.dll\nEXPORTS\n  %s\n' "$dll" '??4?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QAEAAV01@PBD@Z' > assign.def
#       "$lld" -flavor link /lib /machine:x86 /def:assign.def /out:assign.lib
#       "$lld" -flavor link /machine:x86 /subsystem:console /entry:string_assign /export:string_assign \
#           /safeseh:no /timestamp:0 /noimplib /out:pe32-string-assign-$dll.exe assign.obj assign.lib
#   done
        .intel_syntax noprefix
        .text
        .globl _string_assign
_string_assign:
        mov     ecx, [esp + 4]
        push    dword ptr [esp + 8]
        call    dword ptr ["__imp_??4?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@QAEAAV01@PBD@Z"]
        add     eax, [esp + 12]  # Third incoming word only after the method's own purge.
        ret
