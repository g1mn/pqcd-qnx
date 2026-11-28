/* Smallest proof that qcc output runs on the QNX target (task QX09). */
#include <stdio.h>
#include <sys/utsname.h>

int main(void)
{
    struct utsname u;
    if (uname(&u) != 0) {
        perror("uname");
        return 1;
    }
    printf("hello from %s %s %s %s\n", u.sysname, u.release, u.version, u.machine);
#ifdef __QNX__
    printf("built with qcc, __QNX__=%d\n", __QNX__);
#else
    printf("built without __QNX__ (not a QNX build)\n");
#endif
    return 0;
}
