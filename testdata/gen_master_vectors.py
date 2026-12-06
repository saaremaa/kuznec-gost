#!/usr/bin/env python3
"""Генератор эталонных векторов для ACPKM-Master (master_vectors_test.go).

Не зависит от кода на Go: написан прямо по RFC 8645, раздел 6.3, поверх пакета
`cryptography` (AES и 3DES в режиме ECB как исходные блочные шифры).
Запуск:  python3 testdata/gen_master_vectors.py > master_vectors_test.go
Все размеры в байтах (в RFC используются биты).
"""
import math
import warnings

warnings.simplefilter("ignore")
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
except ImportError:  # старая версия cryptography
    TripleDES = algorithms.TripleDES

D = bytes(range(0x80, 0x100))


class Ciph:
    def __init__(self, name, alg, n):
        self.name, self.alg, self.n = name, alg, n

    def E(self, key, blk):
        c = Cipher(self.alg(key), modes.ECB()).encryptor()
        return c.update(blk) + c.finalize()

    def Dec(self, key, blk):
        c = Cipher(self.alg(key), modes.ECB()).decryptor()
        return c.update(blk) + c.finalize()


AES = Ciph("aes", algorithms.AES, 16)
DES3 = Ciph("des3", TripleDES, 8)


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def acpkm(c, key):
    n, k = c.n, len(key)
    j = math.ceil(k / n)
    out = b"".join(c.E(key, D[i * n:(i + 1) * n]) for i in range(j))
    return out[:k]


def inc(blk, c_bytes):
    n = len(blk)
    v = (int.from_bytes(blk[n - c_bytes:], "big") + 1) % (1 << (8 * c_bytes))
    return blk[:n - c_bytes] + v.to_bytes(c_bytes, "big")


def ctr_acpkm_stream(c, N, key, icn, nbytes):
    """Поток ключей CTR-ACPKM (RFC 8645, 6.2.2); N - размер секции в байтах."""
    n = c.n
    ctr = icn + bytes(n - len(icn))
    cb = n - len(icn)
    out, k, blocks_in_sec = b"", key, 0
    for _ in range(math.ceil(nbytes / n)):
        if blocks_in_sec == N // n:
            k, blocks_in_sec = acpkm(c, k), 0
        out += c.E(k, ctr)
        ctr = inc(ctr, cb)
        blocks_in_sec += 1
    return out[:nbytes]


def acpkm_master(c, T, key, d, l):
    """ACPKM-Master(T*, K, d, l) = CTR-ACPKM-Encrypt(T*, K, 1^{n/2}, 0^{d*l})."""
    assert T % d == 0 and T % c.n == 0
    ks = ctr_acpkm_stream(c, T, key, b"\xff" * (c.n // 2), d * l)
    return [ks[i * d:(i + 1) * d] for i in range(l)]


def nsec(msglen, N):
    return max(1, math.ceil(msglen / N))


def ctr_master(c, N, T, key, icn, P):
    n, k = c.n, len(key)
    keys = acpkm_master(c, T, key, k, nsec(len(P), N))
    ctr = icn + bytes(n - len(icn))
    cb = n - len(icn)
    ks = b""
    for j in range(1, math.ceil(len(P) / n) + 1):
        i = math.ceil(j * n / N)
        ks += c.E(keys[i - 1], ctr)
        ctr = inc(ctr, cb)
    return xor(P, ks[:len(P)])


def cbc_master(c, N, T, key, iv, P, decrypt=False):
    n, k = c.n, len(key)
    assert len(P) % n == 0
    keys = acpkm_master(c, T, key, k, nsec(len(P), N))
    prev, out = iv, b""
    for j in range(1, len(P) // n + 1):
        i = math.ceil(j * n / N)
        blk = P[(j - 1) * n:j * n]
        if decrypt:
            out += xor(c.Dec(keys[i - 1], blk), prev)
            prev = blk
        else:
            ct = c.E(keys[i - 1], xor(blk, prev))
            out += ct
            prev = ct
    return out


def cfb_master(c, N, T, key, iv, P, decrypt=False):
    n, k = c.n, len(key)
    keys = acpkm_master(c, T, key, k, nsec(len(P), N))
    prev, out = iv, b""
    b = math.ceil(len(P) / n)
    for j in range(1, b + 1):
        i = math.ceil(j * n / N)
        blk = P[(j - 1) * n:j * n]
        g = c.E(keys[i - 1], prev)[:len(blk)]
        o = xor(blk, g)
        out += o
        prev = blk if decrypt else o
    return out


# --- GCM -------------------------------------------------------------------
def gf128_mul(x, y):
    # Порядок битов GCM: самый левый бит - коэффициент x^0.
    xi, yi = int.from_bytes(x, "big"), int.from_bytes(y, "big")
    z, v = 0, yi
    for i in range(128):
        if (xi >> (127 - i)) & 1:
            z ^= v
        v = (v >> 1) ^ (0xE1 << 120) if v & 1 else v >> 1
    return z.to_bytes(16, "big")


def ghash(h, a, ct):
    def pad(b):
        return b + bytes((-len(b)) % 16)
    data = pad(a) + pad(ct) + (len(a) * 8).to_bytes(8, "big") + (len(ct) * 8).to_bytes(8, "big")
    y = bytes(16)
    for i in range(0, len(data), 16):
        y = gf128_mul(xor(y, data[i:i + 16]), h)
    return y


def gcm_master(c, N, T, key, icn, P, A, tag_len):
    n, k = c.n, len(key)
    assert n == 16
    cb = n - len(icn)
    keys = acpkm_master(c, T, key, k, nsec(len(P), N))
    k1 = acpkm_master(c, T, key, k, 1)[0]
    h = c.E(k1, bytes(n))
    icb0 = icn + bytes(cb - 1) + b"\x01"
    ctr = inc(icb0, cb)
    ks = b""
    for j in range(1, math.ceil(len(P) / n) + 1):
        i = math.ceil(j * n / N)
        ks += c.E(keys[i - 1], ctr)
        ctr = inc(ctr, cb)
    ct = xor(P, ks[:len(P)])
    s = ghash(h, A, ct)
    tag = xor(c.E(k1, icb0), s)[:tag_len]
    return ct, tag


# --- OMAC ------------------------------------------------------------------
def shift_sk(sub, n):
    rb = 0x1B if n == 8 else 0x87
    v = int.from_bytes(sub, "big")
    msb = v >> (8 * n - 1)
    v = (v << 1) & ((1 << (8 * n)) - 1)
    if msb:
        v ^= rb
    return v.to_bytes(n, "big")


def omac_master(c, N, T, key, M, tag_len):
    n, k = c.n, len(key)
    b = max(1, math.ceil(len(M) / n))
    l = nsec(len(M), N)
    mat = acpkm_master(c, T, key, k + n, l)
    ck = bytes(n)
    for j in range(1, b):
        i = math.ceil(j * n / N)
        ck = c.E(mat[i - 1][:k], xor(M[(j - 1) * n:j * n], ck))
    last = M[(b - 1) * n:]
    i = math.ceil(b * n / N)
    ki, sub = mat[i - 1][:k], mat[i - 1][k:]
    if len(last) == n:
        sk, mstar = sub, last
    else:
        sk = shift_sk(sub, n)
        mstar = last + b"\x80" + bytes(n - 1 - len(last))
    return c.E(ki, xor(xor(mstar, ck), sk))[:tag_len]


def go_bytes(b):
    return 'mustHex("%s")' % b.hex()


def pat(n, seed):
    return bytes((seed + 7 * i) & 0xFF for i in range(n))


def main():
    print("// Code generated by testdata/gen_master_vectors.py; DO NOT EDIT.")
    print("// Источник: RFC 8645, раздел 6.3, вычислено независимо с помощью пакета Python")
    print("// `cryptography` (AES-128/256 и 3DES как исходные блочные шифры).")
    print()
    print("package kuznec")
    print()
    print("type masterVector struct {")
    print("\tcipher, mode        string")
    print("\tkey, iv, aad, in    []byte")
    print("\tsection, freq, tag  int")
    print("\tout, outTag         []byte")
    print("}")
    print()
    print("var masterVectors = []masterVector{")

    cases = []  # (шифр, длина ключа, N, T*, длины сообщений)
    for ciph, klen in ((AES, 32), (AES, 16), (DES3, 24)):
        n = ciph.n
        key = pat(klen, 0x11)
        N = 2 * n          # два блока на секцию
        T = klen * 2 if (klen * 2) % n == 0 else klen * n  # мастер-ключ обновляется после двух ключей секций
        T = T if T % n == 0 and T % klen == 0 else klen * n
        for mlen in (0, 1, n - 1, n, n + 1, 3 * n, 7 * n + 3, 20 * n):
            P = pat(mlen, 0x40 + mlen)
            icn = pat(n // 2, 0xA0)[:n // 2]
            if n == 16:
                icn = icn[:12] if len(icn) > 12 else icn
            iv = pat(n, 0x77)
            # CTR (для пустых сообщений вектор не определён; всё равно допустимо)
            out = ctr_master(ciph, N, T, key, icn, P)
            emit(ciph, "ctr", key, icn, b"", P, N, T, 0, out, b"")
            if mlen % n == 0 and mlen > 0:
                out = cbc_master(ciph, N, T, key, iv, P)
                emit(ciph, "cbc", key, iv, b"", P, N, T, 0, out, b"")
            if mlen > 0:
                out = cfb_master(ciph, N, T, key, iv, P)
                emit(ciph, "cfb", key, iv, b"", P, N, T, 0, out, b"")
            # OMAC: d = k + n должно делить T*
            d = klen + n
            To = d * n if (d * 2) % n else d * 2
            To = To if To % n == 0 and To % d == 0 else d * n
            tag = omac_master(ciph, N, To, key, P, n)
            emit(ciph, "omac", key, b"", b"", P, N, To, n, tag, b"")
            if n == 16:
                A = pat(mlen % 37, 0x5A)
                nonce = pat(12, 0xC0)
                ct, tg = gcm_master(ciph, N, T, key, nonce, P, A, 16)
                emit(ciph, "gcm", key, nonce, A, P, N, T, 16, ct, tg)
    print("}")


def emit(ciph, mode, key, iv, aad, inp, N, T, tag, out, outtag):
    print("\t{%s, %s, %s, %s, %s, %s, %d, %d, %d, %s, %s}," % (
        '"%s"' % ciph.name, '"%s"' % mode, go_bytes(key), go_bytes(iv), go_bytes(aad),
        go_bytes(inp), N, T, tag, go_bytes(out), go_bytes(outtag)))


if __name__ == "__main__":
    main()
