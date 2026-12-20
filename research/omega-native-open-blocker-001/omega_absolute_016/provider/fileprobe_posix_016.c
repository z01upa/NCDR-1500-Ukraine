/* Linux reference lane. Uses ordinary descriptors, explicit advisory locks,
 * and an optional atomic replacement of an authored file. Not a Win32 shim. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define PREFIX 64u
#define FULL 6663u
#define TAIL 11u

static const char fixture[] = u8"fixture-\u0407-\u03a9.bin";
static const char missing[] = u8"absent-\u0407-\u03a9.bin";
static const char replacement[] = u8"new-\u0407-\u03a9.bin";
static const char *session;
static unsigned seq;

struct file_ref {
    int fd;
    uintmax_t device;
    uintmax_t inode;
    unsigned generation;
};

static const struct file_ref no_file = { -1, 0, 0, 0 };

static void log_call(const char *step, struct file_ref f, int request, int ok,
                     int error, off_t before, off_t after, size_t count,
                     const unsigned char *data)
{
    size_t i;
    printf("%u %s %ld %ld %s %u %d %ju %ju %d %d %d %jd %jd %zu ",
           ++seq, session, (long)getpid(), (long)gettid(), step,
           f.generation, f.fd, f.device, f.inode, request, ok, error,
           (intmax_t)before, (intmax_t)after, count);
    if (count == 0 || data == NULL) putchar('-');
    else for (i = 0; i < count; ++i) printf("%02x", data[i]);
    putchar('\n');
}

static struct file_ref open_file(const char *step, const char *path, unsigned gen)
{
    struct file_ref f = no_file;
    struct stat st;
    int error;
    f.fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    error = f.fd < 0 ? errno : 0;
    if (f.fd >= 0 && (fstat(f.fd, &st) < 0 || !S_ISREG(st.st_mode))) {
        close(f.fd);
        fprintf(stderr, "expected an ordinary file for %s\n", step);
        return no_file;
    }
    if (f.fd >= 0) {
        f.device = st.st_dev;
        f.inode = st.st_ino;
        f.generation = gen;
    }
    log_call(step, f, 0, f.fd >= 0, error, -1,
             f.fd >= 0 ? lseek(f.fd, 0, SEEK_CUR) : -1, 0, NULL);
    return f;
}

static int lock_file(const char *step, struct file_ref f, int mode)
{
    off_t before = lseek(f.fd, 0, SEEK_CUR);
    int rc = flock(f.fd, mode | LOCK_NB);
    int error = rc < 0 ? errno : 0;
    log_call(step, f, mode | LOCK_NB, rc == 0, error, before,
             lseek(f.fd, 0, SEEK_CUR), 0, NULL);
    return rc == 0;
}

static void read_file(const char *step, struct file_ref f, size_t request, int live)
{
    unsigned char data[FULL];
    off_t before = live ? lseek(f.fd, 0, SEEK_CUR) : -1;
    ssize_t n;
    int error;
    if (request > sizeof(data)) return;
    do n = read(f.fd, data, request);
    while (n < 0 && errno == EINTR);
    error = n < 0 ? errno : 0;
    log_call(step, f, (int)request, n >= 0, error, before,
             live ? lseek(f.fd, 0, SEEK_CUR) : -1,
             n >= 0 ? (size_t)n : 0, n >= 0 ? data : NULL);
}

static void seek_file(const char *step, struct file_ref f, int distance, int from)
{
    off_t before = lseek(f.fd, 0, SEEK_CUR);
    off_t result = lseek(f.fd, distance, from);
    int error = result < 0 ? errno : 0;
    log_call(step, f, distance, result >= 0, error, before,
             lseek(f.fd, 0, SEEK_CUR), 0, NULL);
}

static int close_file(const char *step, struct file_ref f)
{
    off_t before = lseek(f.fd, 0, SEEK_CUR);
    int rc = close(f.fd);
    int error = rc < 0 ? errno : 0;
    log_call(step, f, 0, rc == 0, error, before, -1, 0, NULL);
    return rc == 0;
}

int main(int argc, char **argv)
{
    struct file_ref primary, contender, peer, reopened;
    int rc, error;
    if (argc != 3 || strlen(argv[1]) != 32 ||
        strspn(argv[1], "0123456789abcdef") != 32 ||
        (strcmp(argv[2], "hold") && strcmp(argv[2], "replace"))) return 2;
    session = argv[1];
    primary = open_file("open-primary", fixture, 1);
    if (primary.fd < 0 || !lock_file("flock-primary", primary, LOCK_SH)) return 3;
    read_file("read-prefix", primary, PREFIX, 1);
    contender = open_file("open-contender", fixture, 2);
    if (contender.fd < 0 || lock_file("flock-exclusive", contender, LOCK_EX) ||
        !close_file("close-contender", contender)) return 4;
    peer = open_file("open-peer", fixture, 3);
    if (peer.fd < 0 || !lock_file("flock-peer", peer, LOCK_SH)) return 5;
    read_file("read-peer", peer, TAIL, 1);
    if (!close_file("close-peer", peer)) return 6;

    /* Scratch fixture only. Saving new content at a pathname does not make
     * existing descriptors read from that replacement object on Linux. */
    if (!strcmp(argv[2], "replace")) {
        rc = rename(replacement, fixture);
        error = rc < 0 ? errno : 0;
        log_call("replace-path", no_file, 0, rc == 0, error, -1, -1, 0, NULL);
        if (rc < 0) return 7;
    }
    read_file("read-rest", primary, FULL - PREFIX, 1);
    read_file("read-eof", primary, 1, 1);
    seek_file("seek-tail", primary, -(int)TAIL, SEEK_END);
    read_file("read-tail", primary, TAIL + 8u, 1);
    read_file("read-tail-eof", primary, 1, 1);
    seek_file("seek-before-start", primary, -1, SEEK_SET);
    if (!close_file("close-primary", primary)) return 8;
    read_file("read-closed", primary, 1, 0);
    if (open_file("open-missing", missing, 0).fd >= 0) return 9;
    reopened = open_file("reopen", fixture, 4);
    if (reopened.fd < 0) return 10;
    read_file("read-reopen", reopened, FULL, 1);
    if (!close_file("close-reopen", reopened)) return 11;
    return ferror(stdout) ? 12 : 0;
}
