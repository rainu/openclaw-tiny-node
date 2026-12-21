#include <unistd.h>
int main(void) { static const char s[] = "hello from tiny OpenClaw test\n"; return write(1, s, sizeof(s)-1) == sizeof(s)-1 ? 0 : 1; }
