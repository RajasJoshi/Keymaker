# Every safety-related compiler/linker setting lives here, so it can be reviewed
# in one place. Applied to Keymaker targets via keymaker_apply_safety(<target>).
#
# References: OpenSSF "Compiler Options Hardening Guide for C and C++",
# Clang "C++ Safe Buffers" programming model, LLVM sanitizer documentation.

# --- Warnings: strict, and errors by default -----------------------------------
set(KEYMAKER_WARNINGS
  -Wall -Wextra -Wpedantic
  -Wconversion -Wsign-conversion -Wshorten-64-to-32
  -Wshadow-all -Wnon-virtual-dtor -Woverloaded-virtual
  -Wold-style-cast -Wcast-align -Wcast-qual -Wcast-function-type
  -Wnull-dereference -Wdouble-promotion -Wformat=2 -Wformat-security
  -Wimplicit-fallthrough -Wunused -Wextra-semi -Wundef -Wcomma
  -Wmissing-prototypes -Wunreachable-code-aggressive
  -Wthread-safety
  # Clang "Safe Buffers": flags raw pointer arithmetic / indexing. Interop with
  # OpenSSL's C API is fenced into clearly marked opt-out regions.
  -Wunsafe-buffer-usage
)
if(KEYMAKER_WERROR)
  list(APPEND KEYMAKER_WARNINGS -Werror)
endif()

# --- Hardening (release-style builds) ------------------------------------------
set(KEYMAKER_HARDEN_COMPILE
  -fstack-protector-strong
  -fstack-clash-protection
  -ftrivial-auto-var-init=zero          # no uninitialised stack reads
  -fno-strict-overflow
  -fno-strict-aliasing
  -fno-delete-null-pointer-checks
  -fstrict-flex-arrays=3
  -D_GLIBCXX_ASSERTIONS                 # bounds-checked std:: containers
  -grecord-command-line                 # flags in the debug info: check-hardening.sh verifies FORTIFY from them
)
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
  list(APPEND KEYMAKER_HARDEN_COMPILE -fcf-protection=full)       # CET: IBT + shadow stack
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
  list(APPEND KEYMAKER_HARDEN_COMPILE -mbranch-protection=standard) # PAC + BTI
endif()
set(KEYMAKER_HARDEN_LINK
  -pie
  -Wl,-z,relro -Wl,-z,now               # full RELRO
  -Wl,-z,noexecstack
  -Wl,--as-needed
)

# --- Sanitizers -----------------------------------------------------------------
set(KEYMAKER_SAN_FLAGS "")
if(KEYMAKER_FUZZ AND KEYMAKER_SANITIZERS STREQUAL "")
  set(KEYMAKER_SANITIZERS "address,undefined")
endif()
if(NOT KEYMAKER_SANITIZERS STREQUAL "")
  set(KEYMAKER_SAN_FLAGS
    -fsanitize=${KEYMAKER_SANITIZERS}
    -fno-sanitize-recover=all
    -fno-omit-frame-pointer)
  if(KEYMAKER_SANITIZERS MATCHES "undefined")
    list(APPEND KEYMAKER_SAN_FLAGS -fsanitize=float-divide-by-zero,local-bounds)
  endif()
endif()
if(KEYMAKER_FUZZ)
  # Coverage instrumentation for libFuzzer in every Keymaker target.
  list(APPEND KEYMAKER_SAN_FLAGS -fsanitize=fuzzer-no-link)
endif()

# --- clang-tidy -----------------------------------------------------------------
if(KEYMAKER_CLANG_TIDY)
  find_program(KEYMAKER_CLANG_TIDY_EXE NAMES clang-tidy-19 clang-tidy REQUIRED)
  # Pass the config explicitly: clang-tidy would otherwise search the source
  # file's parent folders and could silently pick up some other .clang-tidy
  # (or none, if the hidden file was not copied).
  set(KEYMAKER_TIDY_CONFIG "${PROJECT_SOURCE_DIR}/.clang-tidy")
  if(NOT EXISTS "${KEYMAKER_TIDY_CONFIG}")
    message(FATAL_ERROR "${KEYMAKER_TIDY_CONFIG} is missing. It is a hidden file: copy the "
                        "repository including dotfiles (e.g. 'cp -a keymaker/. dest/').")
  endif()
  set(KEYMAKER_TIDY_CMD ${KEYMAKER_CLANG_TIDY_EXE} --quiet --config-file=${KEYMAKER_TIDY_CONFIG})
endif()

function(keymaker_apply_safety target)
  target_compile_options(${target} PRIVATE ${KEYMAKER_WARNINGS} ${KEYMAKER_SAN_FLAGS})
  target_link_options(${target} PRIVATE ${KEYMAKER_SAN_FLAGS})
  if(KEYMAKER_HARDENING)
    target_compile_options(${target} PRIVATE ${KEYMAKER_HARDEN_COMPILE})
    # FORTIFY needs optimisation and conflicts with sanitizer interceptors.
    if(KEYMAKER_SANITIZERS STREQUAL "")
      target_compile_options(${target} PRIVATE
        $<$<NOT:$<CONFIG:Debug>>:-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3>)
    endif()
    get_target_property(type ${target} TYPE)
    if(type STREQUAL "EXECUTABLE")
      target_link_options(${target} PRIVATE ${KEYMAKER_HARDEN_LINK})
    else()
      target_link_options(${target} PRIVATE -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack)
    endif()
  endif()
  if(KEYMAKER_CLANG_TIDY)
    set_target_properties(${target} PROPERTIES CXX_CLANG_TIDY "${KEYMAKER_TIDY_CMD}")
  endif()
endfunction()

# Third-party headers (OpenSSL, nlohmann, GoogleTest) need no extra handling:
# they come in through imported targets (OpenSSL::Crypto, nlohmann_json::...,
# GTest::...), whose include directories CMake marks SYSTEM by default, so the
# strict warnings above apply only to Keymaker code.
