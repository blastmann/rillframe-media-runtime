#include <stdio.h>
int rust_alpha(void);
int rust_beta(void);
int main(void) {
    if (rust_alpha() != 123 || rust_beta() != 456) return 1;
    puts("RILLFRAME_DLLTOOL_RAW_DYLIB_PASS");
    return 0;
}
