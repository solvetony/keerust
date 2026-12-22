#include <stdint.h>
using Word = uint32_t;

__device__ void quarter(Word &a, Word &b, Word &c, Word &d) {
    a += b; d ^= a; d = __funnelshift_l(d, d, 16);
    c += d; b ^= c; b = __funnelshift_l(b, b, 12);
    a += b; d ^= a; d = __funnelshift_l(d, d, 8);
    c += d; b ^= c; b = __funnelshift_l(b, b, 7);
}

// Generate keystream only. Field contents stay in host memory.
extern "C" __global__ void chacha(Word *output, const Word *key, Word first, Word count) {
    Word i = blockIdx.x * blockDim.x + threadIdx.x;
    if (i >= count) return;
    const Word initial[16] = {
        0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
        key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7],
        first + i, key[8], key[9], key[10]
    };
    Word x[16];
    #pragma unroll
    for (int i = 0; i < 16; ++i) x[i] = initial[i];
    #pragma unroll
    for (int i = 0; i < 10; ++i) {
        quarter(x[0],x[4],x[8],x[12]); quarter(x[1],x[5],x[9],x[13]);
        quarter(x[2],x[6],x[10],x[14]); quarter(x[3],x[7],x[11],x[15]);
        quarter(x[0],x[5],x[10],x[15]); quarter(x[1],x[6],x[11],x[12]);
        quarter(x[2],x[7],x[8],x[13]); quarter(x[3],x[4],x[9],x[14]);
    }
    #pragma unroll
    for (int j = 0; j < 16; ++j)
        output[i * 16 + j] = x[j] + initial[j];
}
