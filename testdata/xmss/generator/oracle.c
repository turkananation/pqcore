/*
 * Deterministic XMSS/XMSS^MT oracle generator over the pinned xmss-reference.
 *
 * Usage: oracle <xmss|xmssmt> <oid-decimal>
 *
 * Derives the key pair from the corpus seed 00 01 02 ... (3n-1)
 * (S_XMSS || SK_PRF || SEED), sets the leaf index to 3, signs
 * "PQCore oracle <kind> <oid>", and prints one corpus record:
 *
 *   kind oid index public_key signature message
 *
 * all hexadecimal except kind, oid and index. randombytes() is overridden so
 * the reference's own key generation consumes the fixed seed stream.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "params.h"
#include "utils.h"
#include "xmss_core.h"

#define MAX_N 64
#define MAX_SEED (3 * MAX_N)

static const unsigned char *seed_stream;
static unsigned long long seed_length;
static unsigned long long seed_offset;

void randombytes(unsigned char *out, unsigned long long outlen)
{
    unsigned long long i;
    for (i = 0; i < outlen; i++) {
        out[i] = seed_offset < seed_length ? seed_stream[seed_offset] : 0;
        seed_offset++;
    }
}

static void print_hex(const unsigned char *bytes, size_t length)
{
    size_t i;
    for (i = 0; i < length; i++) {
        printf("%02x", bytes[i]);
    }
}

int main(int argc, char **argv)
{
    xmss_params params;
    unsigned char seed[MAX_SEED];
    unsigned char pk[2 * MAX_N];
    unsigned char *sk;
    unsigned char *sm;
    unsigned char msg[128];
    unsigned long long sk_bytes;
    unsigned long long smlen = 0;
    unsigned long long mlen;
    unsigned int i;
    unsigned int n;
    int ret;
    uint32_t oid;
    const char *kind;

    if (argc != 3) {
        fprintf(stderr, "usage: %s <xmss|xmssmt> <oid-decimal>\n", argv[0]);
        return 1;
    }
    kind = argv[1];
    oid = (uint32_t)strtoul(argv[2], NULL, 10);
    memset(&params, 0, sizeof(params));
    if (strcmp(kind, "xmss") == 0) {
        ret = xmss_parse_oid(&params, oid);
    } else {
        ret = xmssmt_parse_oid(&params, oid);
    }
    if (ret != 0) {
        fprintf(stderr, "unsupported parameter set %s %u\n", kind, oid);
        return 2;
    }

    n = params.n;
    for (i = 0; i < 3 * n; i++) {
        seed[i] = (unsigned char)(i & 0xff);
    }
    seed_stream = seed;
    seed_length = 3 * (unsigned long long)n;
    seed_offset = 0;

    sk_bytes = xmss_xmssmt_core_sk_bytes(&params);
    sk = calloc(1, (size_t)sk_bytes);
    mlen = (unsigned long long)snprintf((char *)msg, sizeof(msg),
                                        "PQCore oracle %s %u", kind, oid);
    sm = calloc(1, (size_t)params.sig_bytes + (size_t)mlen);
    if (sk == NULL || sm == NULL) {
        fprintf(stderr, "allocation failed\n");
        return 3;
    }

    if (xmssmt_core_keypair(&params, pk, sk) != 0) {
        fprintf(stderr, "key generation failed\n");
        return 4;
    }

    /* Sign at leaf index 3: the non-fast core recomputes the auth path from
     * the index in the secret key, so writing it is enough. */
    ull_to_bytes(sk, params.index_bytes, 3);
    if (xmssmt_core_sign(&params, sk, sm, &smlen, msg, mlen) != 0) {
        fprintf(stderr, "signing failed\n");
        return 5;
    }

    printf("%s %u 3 ", kind, oid);
    print_hex(pk, params.pk_bytes);
    printf(" ");
    print_hex(sm, params.sig_bytes);
    printf(" ");
    print_hex(msg, (size_t)mlen);
    printf("\n");
    return 0;
}
