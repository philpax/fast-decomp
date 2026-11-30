//! Counting the variadic arguments a `printf` or `scanf` format string describes.

use super::ValueClass;

/// Appends the class of every argument `format` consumes; `false` when the format uses something
/// these rules do not model (positional arguments, `long double`, an unknown conversion), and
/// then nothing may be concluded from it.
pub(crate) fn printf_args(format: &[u8], out: &mut Vec<ValueClass>) -> bool {
    parse_printf(format, out, PrintfMode::RegisterClasses)
}

/// The VC8 narrow printf subset whose operands are unambiguous single IA-32 stack words.
pub(crate) fn printf_word_args(format: &[u8], out: &mut Vec<ValueClass>) -> bool {
    parse_printf(format, out, PrintfMode::Ia32Word)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PrintfMode {
    RegisterClasses,
    Ia32Word,
}

fn parse_printf(format: &[u8], out: &mut Vec<ValueClass>, mode: PrintfMode) -> bool {
    out.clear();
    let mut i = 0;
    while i < format.len() {
        if format[i] != b'%' {
            i += 1;
            continue;
        }
        i += 1;
        if format.get(i) == Some(&b'%') {
            i += 1;
            continue;
        }
        // The grouping flag is not part of the VC8 dialect.
        let flags = if mode == PrintfMode::Ia32Word { &b"-+ #0"[..] } else { &b"-+ #0'"[..] };
        while format.get(i).is_some_and(|c| flags.contains(c)) {
            i += 1;
        }
        // Width and precision: digits, or `*` (an `int` argument). A digit run followed by `$` is a
        // positional argument.
        for part in 0..2 {
            if part == 1 {
                if format.get(i) != Some(&b'.') {
                    break;
                }
                i += 1;
            }
            if format.get(i) == Some(&b'*') {
                out.push(ValueClass::Int);
                i += 1;
            } else {
                while format.get(i).is_some_and(u8::is_ascii_digit) {
                    i += 1;
                }
            }
            if format.get(i) == Some(&b'$') {
                return false;
            }
        }
        if mode == PrintfMode::Ia32Word {
            // Deliberately reject every modifier and the wide aliases C/S, as well as
            // floating-point and %n (disabled by default in VC8).
            out.push(match format.get(i) {
                Some(b'd' | b'i' | b'o' | b'u' | b'x' | b'X' | b'c') => ValueClass::Int,
                Some(b's' | b'p') => ValueClass::Pointer,
                _ => return false,
            });
            i += 1;
            continue;
        }
        // Length modifiers: they change the C type, not the register class, except `L`.
        let mut long_double = false;
        while let Some(&c) = format.get(i) {
            match c {
                b'h' | b'l' | b'j' | b'z' | b't' | b'q' => i += 1,
                b'L' => {
                    long_double = true;
                    i += 1;
                }
                _ => break,
            }
        }
        let Some(&conv) = format.get(i) else { return false };
        i += 1;
        let class = match conv {
            b'd' | b'i' | b'o' | b'u' | b'x' | b'X' | b'c' | b'C' => ValueClass::Int,
            b'e' | b'E' | b'f' | b'F' | b'g' | b'G' | b'a' | b'A' if !long_double => ValueClass::Float,
            b's' | b'S' | b'p' | b'n' => ValueClass::Pointer,
            _ => return false,
        };
        out.push(class);
    }
    true
}

/// The arguments of a `scanf` format: one pointer per conversion that assigns.
pub(crate) fn scanf_args(format: &[u8], out: &mut Vec<ValueClass>) -> bool {
    out.clear();
    let mut i = 0;
    while i < format.len() {
        if format[i] != b'%' {
            i += 1;
            continue;
        }
        i += 1;
        if format.get(i) == Some(&b'%') {
            i += 1;
            continue;
        }
        let assigns = if format.get(i) == Some(&b'*') {
            i += 1;
            false
        } else {
            true
        };
        while format.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if format.get(i) == Some(&b'$') {
            return false;
        }
        while format.get(i).is_some_and(|c| b"hljztLqm".contains(c)) {
            i += 1;
        }
        let Some(&conv) = format.get(i) else { return false };
        i += 1;
        match conv {
            b'[' => {
                // A scan set: `]` right after `[` or `[^` is part of the set.
                if format.get(i) == Some(&b'^') {
                    i += 1;
                }
                if format.get(i) == Some(&b']') {
                    i += 1;
                }
                while format.get(i).is_some_and(|&c| c != b']') {
                    i += 1;
                }
                if format.get(i).is_none() {
                    return false;
                }
                i += 1;
            }
            b'd' | b'i' | b'o' | b'u' | b'x' | b'X' | b'c' | b's' | b'p' | b'n' | b'e' | b'E' | b'f'
            | b'F' | b'g' | b'G' | b'a' | b'A' => {}
            _ => return false,
        }
        if assigns {
            out.push(ValueClass::Pointer);
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use ValueClass::{Float, Int, Pointer};

    fn printf(format: &str) -> Option<Vec<ValueClass>> {
        let mut out = Vec::new();
        printf_args(format.as_bytes(), &mut out).then_some(out)
    }

    fn scanf(format: &str) -> Option<Vec<ValueClass>> {
        let mut out = Vec::new();
        scanf_args(format.as_bytes(), &mut out).then_some(out)
    }

    #[test]
    fn printf_conversions() {
        assert_eq!(printf("plain text"), Some(vec![]));
        assert_eq!(printf("100%% sure"), Some(vec![]));
        assert_eq!(printf("%d %s %f\n"), Some(vec![Int, Pointer, Float]));
        assert_eq!(printf("%-08.3lf|%llu|%zu|%hhx|%p|%c"), Some(vec![Float, Int, Int, Int, Pointer, Int]));
        assert_eq!(printf("%*.*s"), Some(vec![Int, Int, Pointer]));
        assert_eq!(printf("%n%g%a%E"), Some(vec![Pointer, Float, Float, Float]));
    }

    #[test]
    fn printf_refusals() {
        assert_eq!(printf("%1$d"), None);
        assert_eq!(printf("%Lf"), None);
        assert_eq!(printf("%k"), None);
        assert_eq!(printf("trailing %"), None);
    }

    #[test]
    fn printf_words_refuse_unsupported_vc8_formats() {
        let mut out = Vec::new();
        assert!(printf_word_args(b"%% %s %d %*.*s %08x %p", &mut out));
        assert_eq!(out, [Pointer, Int, Int, Int, Pointer, Int, Pointer]);
        for format in [
            "%ls", "%ws", "%S", "%C", "%hd", "%ld", "%lld", "%I64d", "%Iu", "%zu", "%f", "%Lf", "%1$d",
            "%*2$d", "%.*2$s", "%'d", "%k", "%n", "%", "%d %f",
        ] {
            assert!(!printf_word_args(format.as_bytes(), &mut out), "{format}");
        }
    }

    #[test]
    fn scanf_conversions() {
        assert_eq!(scanf("%d %*d %s"), Some(vec![Pointer, Pointer]));
        assert_eq!(scanf("%[^]x] %lf %%"), Some(vec![Pointer, Pointer]));
        assert_eq!(scanf("%2$d"), None);
        assert_eq!(scanf("%[abc"), None);
    }
}
