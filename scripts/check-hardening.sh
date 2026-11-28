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
# True if that startup file carries the AArch64 BTI property. If it cannot be
# found, assume it does, so the binary property stays required.
libc_has_bti() {
    local crt; crt=$(libc_crt)
    [[ "$crt" == /* && -f "$crt" ]] || return 0
    "$READELF" -nW "$crt" 2>/dev/null | grep -q 'AArch64 feature:.*BTI'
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
    # must not count, or this check could never fail.
    check "FORTIFY_SOURCE (_chk)"   "$(grep -Eo '__[a-z0-9_]+_chk\b' <<<"$syms" | grep -vq '^__stack_chk' && echo yes || echo no)"
    case "$machine" in
        *X86-64*|*x86-64*|*Advanced\ Micro\ Devices\ X86-64*)
            check "CET: IBT"    "$(grep -q 'IBT' <<<"$notes" && echo yes || echo no)"
            check "CET: SHSTK"  "$(grep -q 'SHSTK' <<<"$notes" && echo yes || echo no)" ;;
        *AArch64*)
            # 1. Our code: -mbranch-protection=standard puts PAC signing and
            #    BTI landing pads into Keymaker's functions. Always required.
            #    Only keymaker:: functions are searched: the distro builds the
            #    statically linked GoogleTest and libgcc code with these
            #    instructions too, so searching the whole binary would pass
            #    even if our flags were missing. Needs symbols (unstripped).
            dis=$("$OBJDUMP" -dC --no-show-raw-insn "$bin" 2>/dev/null |
                awk '/^[0-9a-f]+ <.*>:$/ { k = index($0, "<keymaker::") > 0 } k' || true)
            check "AArch64 PAC in our code" \
                "$(grep -Eq '\b(paciasp|pacibsp)\b|hint[[:space:]]+#(0x19|25|0x1b|27)\b' <<<"$dis" && echo yes || echo no)"
            check "AArch64 BTI in our code" \
                "$(grep -Eq '\bbti\b|hint[[:space:]]+#(0x22|34|0x24|36|0x26|38)\b' <<<"$dis" && echo yes || echo no)"
            # 2. The ELF property that makes the kernel enforce BTI. The linker
            #    sets it only if *every* linked object has it, including the C
            #    library's startup files (Scrt1.o, crti.o, crtn.o). Debian 13's
            #    glibc has it; Ubuntu 24.04's does not, so no arm64 program
            #    linked there can carry it. Required when the C library
            #    supports it, a warning when it cannot.
            if grep -q 'BTI' <<<"$notes" && grep -q 'PAC' <<<"$notes"; then
                check "AArch64 BTI/PAC property" yes
            elif ! libc_has_bti; then
                printf "  %-28s WARN: not set; this C library's startup files lack it (%s)\n" \
                    "AArch64 BTI/PAC property" "$(libc_crt)"
            else
                check "AArch64 BTI/PAC property" no
            fi ;;
    esac
done
exit $status
