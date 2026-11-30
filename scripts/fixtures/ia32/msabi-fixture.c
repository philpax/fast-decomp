/* Freestanding IA-32 Microsoft calling-convention fixture. No CRT or SDK. */
#define EXPORT __declspec(dllexport) __declspec(noinline)

typedef unsigned int u32;
typedef unsigned long long u64;

EXPORT u64 __cdecl cdecl_pair(u32 low, u32 high) {
    return ((u64)(high + 0x12345678u) << 32) | (low ^ 0x89abcdefu);
}

EXPORT u32 __cdecl fold_pair(u32 low, u32 high) {
    u64 value = cdecl_pair(low, high);
    return ((u32)value >> 3) ^ (u32)(value >> 32);
}

EXPORT u32 __stdcall stdcall_store(volatile u32 *dest, u32 addend) {
    u32 old = *dest;
    *dest = old + addend;
    return old;
}

EXPORT u32 __fastcall fastcall_mix(u32 x, u32 y, u32 bias) {
    return (x * 3u + y) ^ bias;
}

EXPORT u32 __cdecl mixed_calls(volatile u32 *dest, u32 addend, u32 bias) {
    u32 old = stdcall_store(dest, addend);
    return fastcall_mix(old, addend, bias) + *dest;
}

static volatile u32 output = 7u;

void __cdecl entry(void) {
    u32 input = output;
    output = fold_pair(input, input + 1u) ^ mixed_calls(&output, input, input + 2u);
}
