// SPDX-License-Identifier: Apache-2.0
// TЕST FILE

#define _POSIX_C_SOURCE 199309L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <unistd.h>
#include <sys/stat.h>
#include <openssl/evp.h>

#include "bithash.h"

#define IO_BUF_LEN  (1u << 20)
#define TEST_DIR    "hashtest_tmp"

typedef struct {
    const char *name;
    const EVP_MD *(*md)(void);
} EvpAlgo;

typedef struct {
    const char *label;
    long        bytes;
} TestSize;

static const TestSize testSizes[] = {
    { "1MB",   1L * 1024 * 1024 },
    { "16MB",  16L * 1024 * 1024 },
    { "64MB",  64L * 1024 * 1024 },
    { "256MB", 256L * 1024 * 1024 },
    { "1GB",   1024L * 1024 * 1024 },
};
static const size_t testSizeCount = sizeof(testSizes) / sizeof(testSizes[0]);

static char generatedPaths[sizeof(testSizes) / sizeof(testSizes[0])][512];
static size_t generatedCount = 0;

static void cleanupGeneratedFiles(void) {
    for (size_t i = 0; i < generatedCount; i++)
        remove(generatedPaths[i]);
    rmdir(TEST_DIR);
}

static int generateFile(const char *path, long size, uint8_t *ioBuf) {
    FILE *fp = fopen(path, "wb");
    if (!fp)
        return -1;

    unsigned int seed = 12345u;
    long written = 0;
    while (written < size) {
        size_t chunk = (size_t)((size - written) < (long)IO_BUF_LEN ? (size - written) : (long)IO_BUF_LEN);
        for (size_t i = 0; i < chunk; i++) {
            seed = seed * 1103515245u + 12345u;
            ioBuf[i] = (uint8_t)(seed >> 16);
        }
        if (fwrite(ioBuf, 1, chunk, fp) != chunk) {
            fclose(fp);
            return -1;
        }
        written += (long)chunk;
    }

    fclose(fp);
    return 0;
}

static double nowSeconds(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static long fileSize(const char *path) {
    FILE *fp = fopen(path, "rb");
    if (!fp)
        return -1;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return -1;
    }
    long size = ftell(fp);
    fclose(fp);
    return size;
}

static int runEvp(const char *path, const EVP_MD *md, uint8_t *ioBuf, double *outSeconds) {
    FILE *fp = fopen(path, "rb");
    if (!fp)
        return -1;

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        fclose(fp);
        return -1;
    }
    if (EVP_DigestInit_ex(ctx, md, NULL) != 1) {
        EVP_MD_CTX_free(ctx);
        fclose(fp);
        return -1;
    }

    double start = nowSeconds();
    size_t n;
    while ((n = fread(ioBuf, 1, IO_BUF_LEN, fp)) > 0) {
        if (EVP_DigestUpdate(ctx, ioBuf, n) != 1) {
            EVP_MD_CTX_free(ctx);
            fclose(fp);
            return -1;
        }
    }
    int readErr = ferror(fp);

    uint8_t digest[EVP_MAX_MD_SIZE];
    unsigned int digestLen = 0;
    EVP_DigestFinal_ex(ctx, digest, &digestLen);
    *outSeconds = nowSeconds() - start;

    EVP_MD_CTX_free(ctx);
    fclose(fp);
    return readErr ? -1 : 0;
}

static int runBitHash(const char *path, uint8_t *ioBuf, double *outSeconds, uint64_t *outHash) {
    double start = nowSeconds();
    int rc = bitHash_file(path, ioBuf, IO_BUF_LEN, BITHASH_SEED_DEFAULT, outHash);
    *outSeconds = nowSeconds() - start;
    return rc;
}

static void printSpeed(const char *name, long size, double seconds) {
    double mb = (double)size / (1024.0 * 1024.0);
    double mbPerSec = seconds > 0.0 ? mb / seconds : 0.0;
    printf("  %-12s %8.3f s   %9.1f MB/s\n", name, seconds, mbPerSec);
}

static void testFile(const char *path, const EvpAlgo *algos, size_t algoCount, uint8_t *ioBuf) {
    long size = fileSize(path);
    if (size < 0) {
        fprintf(stderr, "cannot open %s\n", path);
        return;
    }

    printf("\n%s (%.2f MB)\n", path, (double)size / (1024.0 * 1024.0));

    for (size_t i = 0; i < algoCount; i++) {
        double seconds;
        if (runEvp(path, algos[i].md(), ioBuf, &seconds) != 0) {
            fprintf(stderr, "  %-12s failed\n", algos[i].name);
            continue;
        }
        printSpeed(algos[i].name, size, seconds);
    }

    double seconds;
    uint64_t hash;
    if (runBitHash(path, ioBuf, &seconds, &hash) != 0) {
        fprintf(stderr, "  %-12s failed\n", "bithash");
        return;
    }
    printSpeed("bithash", size, seconds);
    printf("  bithash digest: %016llx\n", (unsigned long long)hash);
}

int main(void) {
    static const EvpAlgo algos[] = {
        { "md5",    EVP_md5    },
        { "sha1",   EVP_sha1   },
        { "sha256", EVP_sha256 },
        { "sha512", EVP_sha512 },
        { "blake2b", EVP_blake2b512 },
    };
    size_t algoCount = sizeof(algos) / sizeof(algos[0]);

    uint8_t *ioBuf = malloc(IO_BUF_LEN);
    if (!ioBuf) {
        fprintf(stderr, "out of memory\n");
        return 1;
    }

    if (mkdir(TEST_DIR, 0755) != 0 && errno != EEXIST) {
        fprintf(stderr, "cannot create %s\n", TEST_DIR);
        free(ioBuf);
        return 1;
    }
    atexit(cleanupGeneratedFiles);

    printf("generating test files...\n");
    for (size_t i = 0; i < testSizeCount; i++) {
        char path[512];
        snprintf(path, sizeof(path), "%s/%s.bin", TEST_DIR, testSizes[i].label);

        if (generateFile(path, testSizes[i].bytes, ioBuf) != 0) {
            fprintf(stderr, "failed to generate %s\n", path);
            free(ioBuf);
            return 1;
        }
        strncpy(generatedPaths[generatedCount], path, sizeof(generatedPaths[0]) - 1);
        generatedCount++;
    }

    for (size_t i = 0; i < generatedCount; i++)
        testFile(generatedPaths[i], algos, algoCount, ioBuf);

    free(ioBuf);
    return 0;
}
