/*
 * mgm_engine_helper: запечатывание MGM через OpenSSL с провайдером gost
 * (gost-engine 3.x), используется для сверки в gostengine_test.go.
 *
 *   mgm_engine_helper <magma-mgm|kuznyechik-mgm> <key hex> <nonce hex> <aad hex> <plaintext hex>
 *
 * Печатает шифртекст || тег в hex. "-" означает пустую строку.
 *
 * Сборка: gcc -O2 -o mgm_engine_helper mgm_engine_helper.c -lcrypto
 * Запуск с OPENSSL_MODULES, указывающим на каталог с gostprov.so.
 */
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int unhex(const char *s, unsigned char **out) {
    size_t n = strlen(s);
    if (strcmp(s, "-") == 0) n = 0;
    *out = malloc(n / 2 + 1);
    for (size_t i = 0; i + 1 < n + 1 && i < n / 2; i++) {
        unsigned int v;
        sscanf(s + 2 * i, "%2x", &v);
        (*out)[i] = (unsigned char)v;
    }
    return (int)(n / 2);
}

int main(int argc, char **argv) {
    if (argc != 6) {
        fprintf(stderr, "usage: %s cipher key nonce aad plaintext\n", argv[0]);
        return 2;
    }
    unsigned char *key, *nonce, *aad, *pt;
    unsigned char out[1 << 20], tag[16];
    int keylen = unhex(argv[2], &key), noncelen = unhex(argv[3], &nonce);
    int aadlen = unhex(argv[4], &aad), ptlen = unhex(argv[5], &pt);
    (void)keylen;

    if (!OSSL_PROVIDER_load(NULL, "gostprov") || !OSSL_PROVIDER_load(NULL, "default")) {
        fprintf(stderr, "cannot load gostprov\n");
        return 3;
    }
    EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, argv[1], NULL);
    if (!c) { fprintf(stderr, "no cipher %s\n", argv[1]); return 3; }
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    /* Длина тега равна размеру блока шифра (AEAD сообщает размер блока 1). */
    int l = 0, total = 0, tl = strstr(argv[1], "magma") ? 8 : 16;
    if (EVP_EncryptInit_ex(ctx, c, NULL, NULL, NULL) != 1) return 4;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, noncelen, NULL) != 1) return 5;
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) != 1) return 6;
    if (aadlen && EVP_EncryptUpdate(ctx, NULL, &l, aad, aadlen) != 1) return 7;
    if (ptlen) {
        if (EVP_EncryptUpdate(ctx, out, &l, pt, ptlen) != 1) return 8;
        total = l;
    }
    if (EVP_EncryptFinal_ex(ctx, out + total, &l) != 1) return 9;
    total += l;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, tl, tag) != 1) return 10;
    for (int i = 0; i < total; i++) printf("%02x", out[i]);
    for (int i = 0; i < tl; i++) printf("%02x", tag[i]);
    printf("\n");
    return 0;
}
