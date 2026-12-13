/*
 *
 * Copyright (c) 2026 fjralf
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

#ifndef MY_HASH_H
#define MY_HASH_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__GNUC__) || defined(__clang__)
#define MY_HASH_LIKELY(x)   __builtin_expect(!!(x), 1)
#define MY_HASH_INLINE      static inline __attribute__((always_inline))
#define MY_HASH_NOINLINE    __attribute__((noinline))
#else
#define MY_HASH_LIKELY(x)   (x)
#define MY_HASH_INLINE      static inline
#define MY_HASH_NOINLINE
#endif

/* 64 bit weyl style constant for domain separation and seeding */
#define MY_HASH_S0  0x9E3779B97F4A7C15ULL
#define MY_HASH_S1  0xBF58476D1CE4E5B9ULL
#define MY_HASH_S2  0x94D049BB133111EBULL
#define MY_HASH_S3  0xD6E8FEB86659FD93ULL
#define MY_HASH_S4  0xA0761D6478BD642FULL
#define MY_HASH_S5  0xE7037ED1A0B428DBULL
#define MY_HASH_S6  0x8EBC6AF09C88C6E3ULL

/* strict-aliasing-safe unaligned little endian memory load */
MY_HASH_INLINE uint64_t my_hash_read64(const uint8_t *p) {
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

MY_HASH_INLINE uint32_t my_hash_read32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

/* fixed width swap primitive */
MY_HASH_INLINE uint64_t my_hash_swap32(uint64_t x) {
    return (x << 32) | (x >> 32);
}

MY_HASH_INLINE uint64_t my_hash_swap16(uint64_t x) {
    return ((x & 0x0000FFFF0000FFFFULL) << 16) |
           ((x >> 16) & 0x0000FFFF0000FFFFULL);
}

MY_HASH_INLINE uint64_t my_hash_swap8(uint64_t x) {
    return ((x & 0x00FF00FF00FF00FFULL) << 8) |
           ((x >> 8) & 0x00FF00FF00FF00FFULL);
}

MY_HASH_INLINE uint64_t my_hash_swap4(uint64_t x) {
    return ((x & 0x0F0F0F0F0F0F0F0FULL) << 4) |
           ((x >> 4) & 0x0F0F0F0F0F0F0F0FULL);
}

/*
 * 7 round bijective ASX Feistel permutation over (pa, pb)
 * doubling (a + a), and multi-scale swaps
 * (swap32 -> swap16 -> swap8 -> swap4) to achieve full 64 bit avalanche
 */
MY_HASH_INLINE void my_hash_perm(uint64_t *pa, uint64_t *pb) {
    uint64_t a = *pa + MY_HASH_S0;
    uint64_t b = my_hash_swap8(*pb) ^ MY_HASH_S1;

    static const uint64_t rc[7] = {
        0x94D049BB133111EBULL, 0xE64C0B723A531C80ULL,
        0x37C7CD2961752715ULL, 0x89438EE0889731AAULL,
        0xDABF5097AFB93C3FULL, 0x2C3B124ED6DB46D4ULL,
        0x7DB6D405FDFD5169ULL
    };

    for (size_t r = 0; r < 7; r++) {
        a += b;
        uint64_t a2 = a + a;
        if ((r & 3) == 0)      b = my_hash_swap32(b) ^ a2;
        else if ((r & 3) == 1) b = my_hash_swap16(b) ^ a2;
        else if ((r & 3) == 2) b = my_hash_swap8(b)  ^ a2;
        else                   b = my_hash_swap4(b)  ^ a2;

        b += rc[r];
        uint64_t b2 = b + b;
        if ((r & 3) == 0)      a = my_hash_swap4(a)  ^ b2;
        else if ((r & 3) == 1) a = my_hash_swap32(a) ^ b2;
        else if ((r & 3) == 2) a = my_hash_swap16(a) ^ b2;
        else                   a = my_hash_swap8(a)  ^ b2;
    }
    *pa = a;
    *pb = b;
}

/* length domain mixing and final avalanche */
MY_HASH_INLINE uint64_t my_hash_finalize(uint64_t a, uint64_t b, uint64_t len) {
    uint64_t lm = len ^ my_hash_swap32(len);
    lm += my_hash_swap16(lm);
    a = my_hash_swap16(a) + (lm ^ MY_HASH_S2);
    b = my_hash_swap8(b)  ^ (my_hash_swap8(lm) + MY_HASH_S3);
    my_hash_perm(&a, &b);
    return a ^ b;
}

/*
 * bulk hashing path (len > 128)
 * marked noinline to keep the short key fast path compact in L1
 *
 * processes 256 bytes/iter across 4 64B chain
 * (a, b, c, d), each 4x64 bit wide (i = 0..3). using 4 Feistel
 * steps ending with (x1 += x0) balances vector ALU Port 0/1/5 pressure
 * while eliminating multi block sparse collision
 */
MY_HASH_NOINLINE
static uint64_t my_hash_bulk(const uint8_t *p, size_t len, uint64_t h0, uint64_t h1) {
    static const uint64_t sec[32] = {
        0x9E3779B97F4A7C15ULL, 0xBF58476D1CE4E5B9ULL, 0x94D049BB133111EBULL, 0xD6E8FEB86659FD93ULL,
        0xA0761D6478BD642FULL, 0xE7037ED1A0B428DBULL, 0x8EBC6AF09C88C6E3ULL, 0x589965CC75374CC3ULL,
        0x1D8E4E27C47D124FULL, 0xEB44ACCAB455D165ULL, 0xC13FA9A902A6328FULL, 0x91E10DA5C79E7B1DULL,
        0xF1357AEA2E62A9C5ULL, 0xD1B54A32D192ED03ULL, 0x94D049BB133111E9ULL, 0xB54BA1805F5A296BULL,
        0x6A09E667F3BCC909ULL, 0xBB67AE8584CAA73BULL, 0x3C6EF372FE94F82BULL, 0xA54FF53A5F1D36F1ULL,
        0x510E527FADE682D1ULL, 0x9B05688C2B3E6C1FULL, 0x1F83D9ABFB41BD6BULL, 0x5BE0CD19137E2179ULL,
        0x243F6A8885A308D3ULL, 0x13198A2E03707344ULL, 0xA4093822299F31D0ULL, 0x082EFA98EC4E6C89ULL,
        0x452821E638D01377ULL, 0xBE5466CF34E90C6CULL, 0xC0AC29B7C97C50DDULL, 0x3F84D5B5B5470917ULL
    };

    const uint8_t *end = p + len;
    uint64_t a0[4], a1[4];
    for (size_t i = 0; i < 4; i++) {
        a0[i] = h0 ^ sec[i];
        a1[i] = h1 ^ sec[i + 4];
    }

    size_t rem = len;
    if (rem > 256) {
        uint64_t b0[4], b1[4], c0[4], c1[4], d0[4], d1[4];
        for (size_t i = 0; i < 4; i++) {
            b0[i] = h0 ^ sec[i + 8];   b1[i] = h1 ^ sec[i + 12];
            c0[i] = h0 ^ sec[i + 16];  c1[i] = h1 ^ sec[i + 20];
            d0[i] = h0 ^ sec[i + 24];  d1[i] = h1 ^ sec[i + 28];
        }
        while (rem > 256) {
            for (size_t i = 0; i < 4; i++) {
                uint64_t x0 = a0[i] + (my_hash_read64(p +       i * 8) ^ sec[i]);
                uint64_t x1 = a1[i] + (my_hash_read64(p +  32 + i * 8) ^ sec[i + 4]);
                uint64_t y0 = b0[i] + (my_hash_read64(p +  64 + i * 8) ^ sec[i + 8]);
                uint64_t y1 = b1[i] + (my_hash_read64(p +  96 + i * 8) ^ sec[i + 12]);
                uint64_t z0 = c0[i] + (my_hash_read64(p + 128 + i * 8) ^ sec[i + 16]);
                uint64_t z1 = c1[i] + (my_hash_read64(p + 160 + i * 8) ^ sec[i + 20]);
                uint64_t w0 = d0[i] + (my_hash_read64(p + 192 + i * 8) ^ sec[i + 24]);
                uint64_t w1 = d1[i] + (my_hash_read64(p + 224 + i * 8) ^ sec[i + 28]);

                x0 += x1 ^ (x1 + x1); y0 += y1 ^ (y1 + y1); z0 += z1 ^ (z1 + z1); w0 += w1 ^ (w1 + w1);
                x1 ^= my_hash_swap8(x0) + (x0 + x0);
                y1 ^= my_hash_swap8(y0) + (y0 + y0);
                z1 ^= my_hash_swap8(z0) + (z0 + z0);
                w1 ^= my_hash_swap8(w0) + (w0 + w0);
                x0 += my_hash_swap32(x1); y0 += my_hash_swap32(y1);
                z0 += my_hash_swap32(z1); w0 += my_hash_swap32(w1);
                x1 += x0; y1 += y0; z1 += z0; w1 += w0;

                a0[i] = x0; a1[i] = x1;
                b0[i] = y0; b1[i] = y1;
                c0[i] = z0; c1[i] = z1;
                d0[i] = w0; d1[i] = w1;
            }
            p += 256;
            rem -= 256;
        }
        /* fold chain b, c, d back into chain a */
        for (size_t i = 0; i < 4; i++) {
            a0[i] += my_hash_swap16(b0[i]);
            a1[i] ^= my_hash_swap8(b1[i]);
            a0[i] += a1[i] ^ (a1[i] + a1[i]);
            a0[i] ^= my_hash_swap8(c0[i]);
            a1[i] += my_hash_swap16(c1[i]);
            a1[i] ^= my_hash_swap8(a0[i]) + (a0[i] + a0[i]);
            a0[i] += my_hash_swap32(d0[i]);
            a1[i] ^= my_hash_swap4(d1[i]);
            a0[i] += my_hash_swap32(a1[i]);
        }
    }

    /* remaining 64B stripe */
    size_t ts = 0;
    while (rem > 64) {
        const uint64_t *sc = sec + ts;
        for (size_t i = 0; i < 4; i++) {
            uint64_t x0 = a0[i] + (my_hash_read64(p +      i * 8) ^ sc[i]);
            uint64_t x1 = a1[i] + (my_hash_read64(p + 32 + i * 8) ^ sc[i + 4]);
            x0 += x1 ^ (x1 + x1);
            x1 ^= my_hash_swap8(x0) + (x0 + x0);
            x0 += my_hash_swap32(x1);
            x1 ^= my_hash_swap16(x0);
            a0[i] = x0;
            a1[i] = x1;
        }
        p += 64;
        rem -= 64;
        ts = (ts + 4) & 15;
    }

    /* overlapping final 64B tail */
    for (size_t i = 0; i < 4; i++) {
        uint64_t x0 = a0[i] + (my_hash_read64(end - 64 + i * 8) ^ sec[i + 15]);
        uint64_t x1 = a1[i] + (my_hash_read64(end - 32 + i * 8) ^ sec[i + 19]);
        x0 += x1 ^ (x1 + x1);
        x1 ^= my_hash_swap8(x0) + (x0 + x0);
        x0 += my_hash_swap32(x1);
        x1 ^= my_hash_swap16(x0);
        a0[i] = x0;
        a1[i] = x1;
    }

    /* reduce 4x2 lanes down to 128 bit state and finalize */
    uint64_t s0 = h0;
    uint64_t s1 = h1;
    for (size_t i = 0; i < 4; i++) {
        s0 += a0[i];
        s1 ^= a1[i];
        my_hash_perm(&s0, &s1);
    }

    return my_hash_finalize(s0, s1, (uint64_t)len);
}

/*
 * API: compute 64 bit hash
 *
 * @param data  pointer to input buffer (may be NULL if len == 0)
 * @param len   length of input buffer in bytes
 * @param seed  64 bit seed value (0 for unseeded default)
 * @return      64 bit hash digest
 */
static inline uint64_t my_hash_hash64(const void *data, size_t len, uint64_t seed) {
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h0 = 0x7A49D2E81B53C60FULL;
    uint64_t h1 = 0xE291A4F07C385D1BULL;
    if (seed) {
        h0 = seed;
        h1 = MY_HASH_S4;
        my_hash_perm(&h0, &h1);
    }

    /* fast path: 0..16 byte */
    if (MY_HASH_LIKELY(len <= 16)) {
        uint64_t a = 0, b = 0;
        if (len >= 8) {
            a = my_hash_read64(p);
            b = my_hash_read64(p + len - 8);
        } else if (len >= 4) {
            a = my_hash_read32(p);
            b = my_hash_read32(p + len - 4);
        } else if (len > 0) {
            a = ((uint64_t)p[0] << 16) | ((uint64_t)p[len >> 1] << 8) | (uint64_t)p[len - 1];
            b = MY_HASH_S5;
        } else {
            return my_hash_finalize(h0, h1 ^ MY_HASH_S6, 0);
        }
        return my_hash_finalize(a ^ h0, b ^ h1, (uint64_t)len);
    }

    /* 17..32 byte (6 step bijective Feistel before absorbing tail) */
    if (len <= 32) {
        uint64_t a = my_hash_read64(p) ^ h0;
        uint64_t b = my_hash_read64(p + 8) ^ h1;
        a += b ^ (b + b);
        b ^= my_hash_swap8(a) + (a + a);
        a += my_hash_swap32(b) ^ (b + b);
        b ^= my_hash_swap16(a) + (a + a);
        a += my_hash_swap4(b);
        b ^= my_hash_swap8(a);
        a ^= my_hash_read64(p + len - 16);
        b += my_hash_read64(p + len - 8);
        return my_hash_finalize(a, b, (uint64_t)len);
    }

    /* medium path: 33..128 byte */
    if (len <= 128) {
        uint64_t s0 = h0;
        uint64_t s1 = h1;
        size_t rem = len;
        while (rem > 32) {
            s0 ^= my_hash_read64(p +  0);
            s1 += my_hash_read64(p +  8);
            my_hash_perm(&s0, &s1);
            s0 += my_hash_read64(p + 16);
            s1 ^= my_hash_read64(p + 24);
            my_hash_perm(&s0, &s1);
            p += 32;
            rem -= 32;
        }
        if (rem > 16) {
            s0 ^= my_hash_read64(p);
            s1 += my_hash_read64(p + 8);
            my_hash_perm(&s0, &s1);
        }
        const uint8_t *end = (const uint8_t *)data + len;
        return my_hash_finalize(my_hash_read64(end - 16) ^ s0,
                                   my_hash_read64(end - 8) ^ s1, (uint64_t)len);
    }

    /* bulk path: > 128 byte */
    return my_hash_bulk(p, len, h0, h1);
}

#ifdef __cplusplus
}
#endif

#endif /* MY_HASH_H */