# PE32 fixture for ia32_import_cleanup.rs; the imports are not executed.
# Build alongside pe32-import-cleanup.s with Zig and rust-lld:
#   zig cc -target x86-windows-gnu -c pe32-import-moving-esp.s -o moving.obj
#   zig cc -target x86-windows-gnu -c pe32-import-cleanup.s -o callers.obj
#   printf 'LIBRARY ADVAPI32.dll\nEXPORTS\n  InitializeSecurityDescriptor\n  SetSecurityDescriptorDacl\n' > advapi.def
#   printf 'LIBRARY KERNEL32.dll\nEXPORTS\n  CreateEventA\n  EnterCriticalSection\n  LeaveCriticalSection\n' > kernel.def
#   printf 'LIBRARY MSVCR80.dll\nEXPORTS\n  free\n  malloc\n' > crt.def
#   lld=$(rustc --print target-libdir)/../bin/rust-lld
#   for imp in advapi kernel crt; do
#       "$lld" -flavor link /lib /machine:x86 /def:$imp.def /out:$imp.lib
#   done
#   "$lld" -flavor link /machine:x86 /subsystem:console /entry:event_frame \
#       /export:event_frame /export:slot_free /export:thunk_malloc \
#       /export:critical_section_caller /export:critical_section_target /safeseh:no /timestamp:0 /noimplib \
#       /out:pe32-import-moving-esp.exe moving.obj callers.obj advapi.lib kernel.lib crt.lib
        .intel_syntax noprefix
        .text
        .globl _event_frame
_event_frame:
        sub     esp, 0x28
        push    1
        lea     eax, [esp + 0x10]
        push    eax
        call    dword ptr [__imp__InitializeSecurityDescriptor]

        push    0
        push    0
        push    1
        lea     ecx, [esp + 0x18]
        push    ecx
        call    dword ptr [__imp__SetSecurityDescriptorDacl]

        # First incoming word, reached only after the two callee purges.
        push    dword ptr [esp + 0x2c]
        push    0
        push    1
        lea     ecx, [esp + 0xc]
        lea     edx, [esp + 0x18]
        push    ecx
        # These adjacent stores initialize the pointee, not more arguments.
        mov     dword ptr [esp + 0x10], 0xc
        mov     [esp + 0x14], edx
        mov     dword ptr [esp + 0x18], 0
        call    dword ptr [__imp__CreateEventA]
        add     esp, 0x28
        ret

        .globl _critical_section_caller
_critical_section_caller:
        push    55             # Discarded by the caller, outside the purge.
        push    77             # Discarded by the callee, but never read.
        push    19
        push    dword ptr [esp + 0x10]
        call    _critical_section_target
        add     esp, 4
        inc     eax
        ret

        .globl _critical_section_target
_critical_section_target:
        push    dword ptr [esp + 4]
        call    dword ptr [__imp__EnterCriticalSection]
        push    dword ptr [esp + 4]
        call    dword ptr [__imp__LeaveCriticalSection]
        mov     eax, [esp + 8]
        ret     12
