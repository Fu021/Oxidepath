#include <stddef.h>
#include <stdio.h>
#include <sys/types.h>
#include <time.h>

struct rand_data;

extern void aws_lc_0_47_0_CRYPTO_library_init(void);
extern int aws_lc_0_47_0_RAND_bytes(unsigned char *dest, size_t count);
extern struct rand_data *__real_aws_lc_0_47_0_jent_entropy_collector_alloc(unsigned int rate, unsigned int flags);
extern ssize_t __real_aws_lc_0_47_0_jent_read_entropy(struct rand_data *collector, char *dest, size_t count);

static double milliseconds(clockid_t clock_id) {
    struct timespec instant;
    clock_gettime(clock_id, &instant);
    return (double)instant.tv_sec * 1000 + (double)instant.tv_nsec / 1000000;
}

static void report(const char *label, double wall, double cpu) {
    const double elapsed = milliseconds(CLOCK_MONOTONIC) - wall;
    const double cpu_elapsed = milliseconds(CLOCK_THREAD_CPUTIME_ID) - cpu;
    printf("%s,%.6f,%.6f\n", label, elapsed, cpu_elapsed);
}

struct rand_data *__wrap_aws_lc_0_47_0_jent_entropy_collector_alloc(unsigned int rate, unsigned int flags) {
    const double cpu = milliseconds(CLOCK_THREAD_CPUTIME_ID);
    const double wall = milliseconds(CLOCK_MONOTONIC);
    struct rand_data *collector = __real_aws_lc_0_47_0_jent_entropy_collector_alloc(rate, flags);
    report("jitter_collector", wall, cpu);
    return collector;
}

ssize_t __wrap_aws_lc_0_47_0_jent_read_entropy(struct rand_data *collector, char *dest, size_t count) {
    const double cpu = milliseconds(CLOCK_THREAD_CPUTIME_ID);
    const double wall = milliseconds(CLOCK_MONOTONIC);
    const ssize_t size = __real_aws_lc_0_47_0_jent_read_entropy(collector, dest, count);
    report("jitter_seed", wall, cpu);
    return size;
}

int main(void) {
    unsigned char entropy[32];
    const double setup_cpu = milliseconds(CLOCK_THREAD_CPUTIME_ID);
    const double setup_wall = milliseconds(CLOCK_MONOTONIC);
    aws_lc_0_47_0_CRYPTO_library_init();
    report("library_init", setup_wall, setup_cpu);
    for (int index = 1; index <= 3; index++) {
        const double cpu = milliseconds(CLOCK_THREAD_CPUTIME_ID);
        const double wall = milliseconds(CLOCK_MONOTONIC);
        if (aws_lc_0_47_0_RAND_bytes(entropy, sizeof entropy) != 1) {
            return 1;
        }
        report(index == 1 ? "first_rand" : "later_rand", wall, cpu);
    }
    return 0;
}
