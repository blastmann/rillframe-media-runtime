#include <stdio.h>
__declspec(dllimport) int fixture_alpha(void);
__declspec(dllimport) int fixture_beta(void);
int main(void) {
    if (fixture_alpha() != 123 || fixture_beta() != 456) return 1;
    puts("RILLFRAME_DLLTOOL_DIRECT_PASS");
    return 0;
}
