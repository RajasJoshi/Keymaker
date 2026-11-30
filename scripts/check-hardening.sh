#!/usr/bin/env bash
# Verify that hardening flags actually landed in an ELF binary (not just in
# the build files). Exit 1 if any required property is missing.
#
#   scripts/check-hardening.sh build/release/tests/keymaker_tests [more binaries...]
set -euo pipefail

READELF=$(command -v readelf || command -v llvm-readelf-19 || command -v llvm-readelf || true)
[[ -n "$READELF" ]] || { echo "readelf not found (install binutils or llvm)"; exit 2; }

OBJDUMP=${OBJDUMP:-$(command -v objdump || command -v llvm-objdump-19 || command -v llvm-objdump || true)}
[[ -n "$OBJDUMP" ]] || { echo "objdump not found (install binutils or llvm)"; exit 2; }

status=0
check() { # name, condition result
    if [[ "$2" == "yes" ]]; then printf "  %-28s ok\n" "$1"; else printf "  %-28s MISSING\n" "$1"; status=1; fi
}
# The C library startup file the compiler links into PIE executables.
# CC may carry arguments (e.g. "clang-19 --target=aarch64-linux-gnu").
libc_crt() { ${CC:-cc} -print-file-name=Scrt1.o 2>/dev/null || true; }
# True if that startup file carries the given property ("AArch64 feature:.*BTI",
# "x86 feature:.*IBT"). If it cannot be found, assume it does, so the binary
# property stays required.
libc_has() {
    local crt; crt=$(libc_crt)
    [[ "$crt" == /* && -f "$crt" ]] || return 0
    "$READELF" -nW "$crt" 2>/dev/null | grep -q "$1"
}
# Instructions of Keymaker's own functions (keymaker:: namespace). The distro
# builds the statically linked GoogleTest and libgcc code with landing pads
# too, so searching the whole binary would pass even if our flags were
# missing. Needs symbols (unstripped).
our_code() {
    "$OBJDUMP" -dC --no-show-raw-insn "$1" 2>/dev/null |
        awk '/^[0-9a-f]+ <.*>:$/ { k = index($0, "<keymaker::") > 0 } k' || true
}
# "N M": N Keymaker compile units in the debug info, M of them compiled with
# _FORTIFY_SOURCE=3 (flags recorded by -grecord-command-line).
fortify_units() {
    "$READELF" --debug-dump=info "$1" 2>/dev/null | awk '
        /DW_TAG_compile_unit/ { cu = 1; p = "" }
        cu && /DW_AT_producer/ { p = $0 }
        cu && /DW_AT_name/ { if ($0 ~ /\/(core|link|compute)\//) { n++; if (p ~ /_FORTIFY_SOURCE=3/) ok++ } cu = 0 }
        END { print n + 0, ok + 0 }'
}
# A property the linker sets only if every linked object has it, including
# the C library's startup files (Scrt1.o, crti.o, crtn.o): required when the C
# library has it, a warning when it does not (nothing in Keymaker can fix that).
property() { # label, pattern in the binary's notes, pattern in Scrt1.o's notes
    if grep -Eq "$2" <<<"$notes"; then
        check "$1" yes
    elif ! libc_has "$3"; then
        printf "  %-28s WARN: not set; this C library's startup files lack it (%s)\n" "$1" "$(libc_crt)"
    else
        check "$1" no
    fi
}

for bin in "$@"; do
    echo "== $bin"
    hdr=$("$READELF" -hW "$bin")
    seg=$("$READELF" -lW "$bin")
    dyn=$("$READELF" -dW "$bin" 2>/dev/null || true)
    syms=$("$READELF" -sW --dyn-syms "$bin" 2>/dev/null || true)
    notes=$("$READELF" -nW "$bin" 2>/dev/null || true)
    machine=$(awk -F: '/Machine:/ {gsub(/^ +/,"",$2); print $2}' <<<"$hdr")

    check "PIE (ET_DYN)"            "$(grep -q 'Type:.*DYN' <<<"$hdr" && echo yes || echo no)"
    check "RELRO segment"           "$(grep -q 'GNU_RELRO' <<<"$seg" && echo yes || echo no)"
    check "BIND_NOW (full RELRO)"   "$(grep -Eq 'BIND_NOW|FLAGS_1.*NOW' <<<"$dyn" && echo yes || echo no)"
    check "Non-executable stack"    "$(grep 'GNU_STACK' <<<"$seg" | grep -vq 'RWE' && echo yes || echo no)"
    check "Stack protector"         "$(grep -q '__stack_chk_fail' <<<"$syms" && echo yes || echo no)"
    # FORTIFY shows up as __*_chk imports (e.g. __memcpy_chk). The stack
    # protector's __stack_chk_fail / __stack_chk_guard also end in _chk and
    # must not count, or this check could never fail. A binary can also have
    # no call the C library fortifies (glibc versions differ), so without a
    # _chk import every Keymaker compile unit must have been built with
    # _FORTIFY_SOURCE=3, as recorded in the debug info.
    if grep -Eo '__[a-z0-9_]+_chk\b' <<<"$syms" | grep -vq '^__stack_chk'; then
        check "FORTIFY_SOURCE (_chk)" yes
    else
        read -r units fortified <<<"$(fortify_units "$bin")"
        if [[ "$units" -gt 0 && "$units" == "$fortified" ]]; then
            printf "  %-28s ok (no fortifiable call; all %s Keymaker units built with it)\n" "FORTIFY_SOURCE=3" "$units"
        else
            check "FORTIFY_SOURCE (_chk)" no
        fi
    fi
    dis=$(our_code "$bin")
    if [[ -z "$dis" ]]; then
        echo "  (no keymaker:: functions found: stripped binary? the 'in our code' checks need symbols;"
        echo "   check the unstripped build output instead)"
    fi
    case "$machine" in
        *X86-64*|*x86-64*|*Advanced\ Micro\ Devices\ X86-64*)
            # -fcf-protection=full: endbr64 landing pads in our code (always
            # required), and the IBT / SHSTK property (needs a CET C library;
            # Ubuntu 24.04's has it, Debian 13's does not).
            check "CET IBT in our code" "$(grep -Eq '\bendbr64\b' <<<"$dis" && echo yes || echo no)"
            property "CET IBT property" 'x86 feature:.*IBT' 'x86 feature:.*IBT'
            property "CET SHSTK property" 'x86 feature:.*SHSTK' 'x86 feature:.*SHSTK' ;;
        *AArch64*)
            # -mbranch-protection=standard: PAC signing and BTI landing pads in
            # our code (always required), and the BTI/PAC property (needs a C
            # library built for it; Debian 13's is, Ubuntu 24.04's is not).
            check "AArch64 PAC in our code" \
                "$(grep -Eq '\b(paciasp|pacibsp)\b|hint[[:space:]]+#(0x19|25|0x1b|27)\b' <<<"$dis" && echo yes || echo no)"
            check "AArch64 BTI in our code" \
                "$(grep -Eq '\bbti\b|hint[[:space:]]+#(0x22|34|0x24|36|0x26|38)\b' <<<"$dis" && echo yes || echo no)"
            property "AArch64 BTI/PAC property" 'AArch64 feature:.*BTI.*PAC' 'AArch64 feature:.*BTI' ;;
    esac
done
exit $status
