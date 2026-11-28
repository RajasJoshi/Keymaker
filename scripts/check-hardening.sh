#!/usr/bin/env bash
# Verify that hardening flags actually landed in an ELF binary (not just in
# the build files). Exit 1 if any required property is missing.
#
#   scripts/check-hardening.sh build/release/tests/keymaker_tests [more binaries...]
set -euo pipefail

READELF=$(command -v readelf || command -v llvm-readelf-19 || command -v llvm-readelf || true)
[[ -n "$READELF" ]] || { echo "readelf not found (install binutils or llvm)"; exit 2; }

status=0
check() { # name, condition result
    if [[ "$2" == "yes" ]]; then printf "  %-28s ok\n" "$1"; else printf "  %-28s MISSING\n" "$1"; status=1; fi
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
            check "AArch64 BTI" "$(grep -q 'BTI' <<<"$notes" && echo yes || echo no)"
            check "AArch64 PAC" "$(grep -q 'PAC' <<<"$notes" && echo yes || echo no)" ;;
    esac
done
exit $status
