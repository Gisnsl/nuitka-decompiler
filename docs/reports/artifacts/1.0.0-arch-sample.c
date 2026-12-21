/* 1.0.0 named-tools proof sample: real ELF for non-x86_64 architectures.
   NOT a Nuitka binary: plain C with symbols present. It only proves the
   four named tools run and agree on arch/functions/strings on aarch64
   and arm32; it proves nothing about Nuitka constants/impl recovery. */
#include <stdio.h>
#include <string.h>

static const char *GREETING_AR = "مرحباً بالعالم من عيّنة المعمارية";
static const char *GREETING_EN = "hello from the architecture sample";

__attribute__((noinline)) const char *greet_arabic(void) {
    return GREETING_AR;
}

__attribute__((noinline)) const char *greet_english(void) {
    return GREETING_EN;
}

__attribute__((noinline)) const char *classify_value(int value) {
    if (value < 0)
        return "سالب negative";
    if (value == 0)
        return "صفر zero";
    return "موجب positive";
}

__attribute__((noinline)) long total_upto(long n) {
    long total = 0;
    for (long i = 1; i <= n; i++)
        total += i;
    return total;
}

typedef const char *(*greet_fn)(void);
static greet_fn greet_table[2] = {greet_arabic, greet_english};

int main(int argc, char **argv) {
    printf("%s\n", greet_table[0]());
    printf("%s\n", greet_table[1]());
    printf("%s %ld argc=%d\n", classify_value(argc - 1), total_upto(10), argc);
    if (argc > 1 && strcmp(argv[1], "--english") == 0)
        printf("english mode enabled\n");
    return 0;
}
