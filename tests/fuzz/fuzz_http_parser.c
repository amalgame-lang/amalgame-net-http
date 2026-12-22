/* libFuzzer-style harness for the pure-Amalgame HttpParser of
 * amalgame-net-http. gen.c is what amc emits for the package sources +
 * fuzz_http_parser.am (no main); it is included so the harness shares
 * its translation unit (the runtime's exception state is a per-TU
 * static). Input = the bytes handed to the parser as one string. */
#include <stdint.h>
#include <stddef.h>
#include "gen.c"

void amfuzz_fail(const char* msg) __attribute__((weak));

int LLVMFuzzerInitialize(int* argc, char*** argv) {
    (void)argc; (void)argv;
    GC_INIT();
    __amc_init_char_table();          /* lazily-built static cache: build it up front */
#ifdef AMFUZZ_GC_ARENA
    amfuzz_gc_arena_enable();
#endif
    return 0;
}

static void fail(const char* msg) {
    if (amfuzz_fail) amfuzz_fail(msg);
    fprintf(stderr, "FUZZ ORACLE FAILURE: %s\n", msg);
    abort();
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size > 1 << 20) return 0;
    char* s = (char*)GC_MALLOC_ATOMIC(size + 1);
    memcpy(s, data, size);
    s[size] = 0;                      /* Amalgame strings end at the first NUL */
    if (setjmp(_am_ex.env) != 0) {
        char msg[512];
        snprintf(msg, sizeof msg, "uncaught exception %s: %s", _am_ex.type, _am_ex.message);
        fail(msg);
    }
    code_string r = Amalgame_Net_Http_FuzzHttpParser_Run(s);
    if (r && r[0] == '!') fail(r + 1);
    return 0;
}
