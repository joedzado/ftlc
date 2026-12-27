// MIT License, see LICENSE
// Copyright (c) 2026 Rysana, Inc.

//@section-c arm_neon.h
#if defined(__aarch64__)
#include <stdint.h>

void __builtin_ftl_vnop1(long insn, void* d, const void* a);
void __builtin_ftl_vnop2(long insn, void* d, const void* a, const void* b);
void __builtin_ftl_vnop3(long insn, void* d, const void* c, const void* a, const void* b);
void __builtin_ftl_vntbl2(long insn, void* d, const void* t0, const void* t1, const void* idx);
void __builtin_ftl_vld64(void* d, const void* p);
void __builtin_ftl_vst64(void* p, const void* s);
void __builtin_ftl_vngpr(long insn, void* d, unsigned long long x);
void __builtin_ftl_vnins(long insn, void* d, const void* a, unsigned long long x);
unsigned long long __builtin_ftl_vnint(long insn, const void* a);
unsigned long long __builtin_ftl_vnred(long insn, long sz, const void* a);
void __builtin_ftl_vnldn(long cnt, void* out, const void* p);
void __builtin_ftl_vnst2v(void* p, const void* a0, const void* a1);
void __builtin_ftl_vnst3v(void* p, const void* a0, const void* a1, const void* a2);
void __builtin_ftl_vnst4v(void* p, const void* a0, const void* a1, const void* a2, const void* a3);
void __builtin_ftl_vntbl4(long insn, void* d, const void* t0, const void* t1, const void* t2, const void* t3, const void* idx);
void __builtin_ftl_vntbx4(long insn, void* d, const void* def, const void* t0, const void* t1, const void* t2, const void* t3, const void* idx);
void __builtin_ftl_vmov(void* d, const void* s);

typedef struct __ftl_nv128 { _Alignas(16) unsigned long long __ftl_v[2]; } __ftl_nv128;

typedef struct int8x8_t { _Alignas(8) signed char __ftl_v[8]; } int8x8_t;
typedef struct int16x4_t { _Alignas(8) short __ftl_v[4]; } int16x4_t;
typedef struct int32x2_t { _Alignas(8) int __ftl_v[2]; } int32x2_t;
typedef struct int64x1_t { _Alignas(8) long long __ftl_v[1]; } int64x1_t;
typedef struct uint8x8_t { _Alignas(8) unsigned char __ftl_v[8]; } uint8x8_t;
typedef struct uint16x4_t { _Alignas(8) unsigned short __ftl_v[4]; } uint16x4_t;
typedef struct uint32x2_t { _Alignas(8) unsigned int __ftl_v[2]; } uint32x2_t;
typedef struct uint64x1_t { _Alignas(8) unsigned long long __ftl_v[1]; } uint64x1_t;
typedef struct float32x2_t { _Alignas(8) float __ftl_v[2]; } float32x2_t;
typedef struct float64x1_t { _Alignas(8) double __ftl_v[1]; } float64x1_t;
typedef unsigned char poly8_t;
typedef unsigned short poly16_t;
typedef unsigned long long poly64_t;
typedef struct poly8x8_t { _Alignas(8) unsigned char __ftl_v[8]; } poly8x8_t;
typedef struct poly16x4_t { _Alignas(8) unsigned short __ftl_v[4]; } poly16x4_t;
typedef struct poly64x1_t { _Alignas(8) unsigned long long __ftl_v[1]; } poly64x1_t;

typedef struct int8x16_t { _Alignas(16) signed char __ftl_v[16]; } int8x16_t;
typedef struct int16x8_t { _Alignas(16) short __ftl_v[8]; } int16x8_t;
typedef struct int32x4_t { _Alignas(16) int __ftl_v[4]; } int32x4_t;
typedef struct int64x2_t { _Alignas(16) long long __ftl_v[2]; } int64x2_t;
typedef struct uint8x16_t { _Alignas(16) unsigned char __ftl_v[16]; } uint8x16_t;
typedef struct uint16x8_t { _Alignas(16) unsigned short __ftl_v[8]; } uint16x8_t;
typedef struct uint32x4_t { _Alignas(16) unsigned int __ftl_v[4]; } uint32x4_t;
typedef struct uint64x2_t { _Alignas(16) unsigned long long __ftl_v[2]; } uint64x2_t;
typedef struct float32x4_t { _Alignas(16) float __ftl_v[4]; } float32x4_t;
typedef struct float64x2_t { _Alignas(16) double __ftl_v[2]; } float64x2_t;
typedef struct poly8x16_t { _Alignas(16) unsigned char __ftl_v[16]; } poly8x16_t;
typedef struct poly16x8_t { _Alignas(16) unsigned short __ftl_v[8]; } poly16x8_t;
typedef struct poly64x2_t { _Alignas(16) unsigned long long __ftl_v[2]; } poly64x2_t;
typedef struct poly128_t { _Alignas(16) unsigned long long __ftl_v[2]; } poly128_t;

typedef struct uint8x16x2_t { uint8x16_t val[2]; } uint8x16x2_t;
typedef struct uint32x4x2_t { uint32x4_t val[2]; } uint32x4x2_t;
typedef struct int32x4x2_t { int32x4_t val[2]; } int32x4x2_t;
typedef struct uint16x8x2_t { uint16x8_t val[2]; } uint16x8x2_t;
typedef struct uint64x2x2_t { uint64x2_t val[2]; } uint64x2x2_t;
typedef struct int8x16x2_t { int8x16_t val[2]; } int8x16x2_t;
typedef struct uint8x16x3_t { uint8x16_t val[3]; } uint8x16x3_t;
typedef struct uint8x16x4_t { uint8x16_t val[4]; } uint8x16x4_t;
typedef struct uint8x8x2_t { uint8x8_t val[2]; } uint8x8x2_t;
typedef struct uint8x8x3_t { uint8x8_t val[3]; } uint8x8x3_t;
typedef struct uint8x8x4_t { uint8x8_t val[4]; } uint8x8x4_t;
typedef struct uint16x4x2_t { uint16x4_t val[2]; } uint16x4x2_t;
typedef struct int8x8x2_t { int8x8_t val[2]; } int8x8x2_t;

inline __ftl_nv128 __ftl_nv_from64(const void* p) {
  __ftl_nv128 r;
  __builtin_ftl_vld64(&r, p);
  return r;
}
inline void __ftl_nv_store64(void* p, __ftl_nv128 v) {
  __builtin_ftl_vst64(p, &v);
}
inline unsigned long long __ftl_nv_to64(__ftl_nv128 v) {
  return __builtin_ftl_vnint(0x9E660000L, &v);
}

#define __FTLN_V1(name, R, A, enc) \
  inline R name(A a) { R r; __builtin_ftl_vnop1((enc), &r, &a); return r; }
#define __FTLN_V2(name, R, A, B, enc) \
  inline R name(A a, B b) { R r; __builtin_ftl_vnop2((enc), &r, &a, &b); return r; }
#define __FTLN_V3(name, R, C, A, B, enc) \
  inline R name(C c, A a, B b) { R r; __builtin_ftl_vnop3((enc), &r, &c, &a, &b); return r; }
#define __FTLN_D1(name, R, A, enc) \
  inline R name(A a) { \
    __ftl_nv128 __a = __ftl_nv_from64(&a), __r; \
    __builtin_ftl_vnop1((enc), &__r, &__a); \
    R r; __ftl_nv_store64(&r, __r); return r; \
  }
#define __FTLN_D2(name, R, A, B, enc) \
  inline R name(A a, B b) { \
    __ftl_nv128 __a = __ftl_nv_from64(&a), __b = __ftl_nv_from64(&b), __r; \
    __builtin_ftl_vnop2((enc), &__r, &__a, &__b); \
    R r; __ftl_nv_store64(&r, __r); return r; \
  }
#define __FTLN_CASTQ(name, R, A) \
  inline R name(A a) { R r; __builtin_ftl_vmov(&r, &a); return r; }
#define __FTLN_CASTD(name, R, A) \
  inline R name(A a) { R r; __builtin_memcpy(&r, &a, 8); return r; }

/* Reinterpret casts */
__FTLN_CASTQ(vreinterpretq_s8_u8, int8x16_t, uint8x16_t)
__FTLN_CASTQ(vreinterpretq_u8_s8, uint8x16_t, int8x16_t)
__FTLN_CASTQ(vreinterpretq_u16_u8, uint16x8_t, uint8x16_t)
__FTLN_CASTQ(vreinterpretq_u8_u16, uint8x16_t, uint16x8_t)
__FTLN_CASTQ(vreinterpretq_u32_u8, uint32x4_t, uint8x16_t)
__FTLN_CASTQ(vreinterpretq_u8_u32, uint8x16_t, uint32x4_t)
__FTLN_CASTQ(vreinterpretq_u64_u8, uint64x2_t, uint8x16_t)
__FTLN_CASTQ(vreinterpretq_u8_u64, uint8x16_t, uint64x2_t)
__FTLN_CASTQ(vreinterpretq_s16_u8, int16x8_t, uint8x16_t)
__FTLN_CASTQ(vreinterpretq_u8_s16, uint8x16_t, int16x8_t)
__FTLN_CASTQ(vreinterpretq_s32_u8, int32x4_t, uint8x16_t)
__FTLN_CASTQ(vreinterpretq_u8_s32, uint8x16_t, int32x4_t)
__FTLN_CASTQ(vreinterpretq_s64_u8, int64x2_t, uint8x16_t)
__FTLN_CASTQ(vreinterpretq_u8_s64, uint8x16_t, int64x2_t)
__FTLN_CASTQ(vreinterpretq_s16_s32, int16x8_t, int32x4_t)
__FTLN_CASTQ(vreinterpretq_s32_s16, int32x4_t, int16x8_t)
__FTLN_CASTQ(vreinterpretq_s32_u32, int32x4_t, uint32x4_t)
__FTLN_CASTQ(vreinterpretq_u32_s32, uint32x4_t, int32x4_t)
__FTLN_CASTQ(vreinterpretq_s8_s16, int8x16_t, int16x8_t)
__FTLN_CASTQ(vreinterpretq_s16_s8, int16x8_t, int8x16_t)
__FTLN_CASTQ(vreinterpretq_u16_u32, uint16x8_t, uint32x4_t)
__FTLN_CASTQ(vreinterpretq_u32_u16, uint32x4_t, uint16x8_t)
__FTLN_CASTQ(vreinterpretq_u32_u64, uint32x4_t, uint64x2_t)
__FTLN_CASTQ(vreinterpretq_u64_u32, uint64x2_t, uint32x4_t)
__FTLN_CASTQ(vreinterpretq_u16_u64, uint16x8_t, uint64x2_t)
__FTLN_CASTQ(vreinterpretq_u64_u16, uint64x2_t, uint16x8_t)
__FTLN_CASTQ(vreinterpretq_s64_u64, int64x2_t, uint64x2_t)
__FTLN_CASTQ(vreinterpretq_u64_s64, uint64x2_t, int64x2_t)
__FTLN_CASTQ(vreinterpretq_s16_u16, int16x8_t, uint16x8_t)
__FTLN_CASTQ(vreinterpretq_u16_s16, uint16x8_t, int16x8_t)
__FTLN_CASTQ(vreinterpretq_u8_p128, uint8x16_t, poly128_t)
__FTLN_CASTQ(vreinterpretq_u64_p128, uint64x2_t, poly128_t)
__FTLN_CASTQ(vreinterpretq_p128_u64, poly128_t, uint64x2_t)
__FTLN_CASTQ(vreinterpretq_p128_u8, poly128_t, uint8x16_t)

__FTLN_CASTD(vreinterpret_s32_u32, int32x2_t, uint32x2_t)
__FTLN_CASTD(vreinterpret_u32_s32, uint32x2_t, int32x2_t)
__FTLN_CASTD(vreinterpret_s32_u64, int32x2_t, uint64x1_t)
__FTLN_CASTD(vreinterpret_u64_s32, uint64x1_t, int32x2_t)
__FTLN_CASTD(vreinterpret_u16_s32, uint16x4_t, int32x2_t)
__FTLN_CASTD(vreinterpret_u64_u8, uint64x1_t, uint8x8_t)
__FTLN_CASTD(vreinterpret_u8_u64, uint8x8_t, uint64x1_t)
__FTLN_CASTD(vreinterpret_s8_u8, int8x8_t, uint8x8_t)
__FTLN_CASTD(vreinterpret_u8_s8, uint8x8_t, int8x8_t)
__FTLN_CASTD(vreinterpret_u32_u8, uint32x2_t, uint8x8_t)
__FTLN_CASTD(vreinterpret_u8_u32, uint8x8_t, uint32x2_t)
__FTLN_CASTD(vreinterpret_u16_u8, uint16x4_t, uint8x8_t)
__FTLN_CASTD(vreinterpret_u8_u16, uint8x8_t, uint16x4_t)
__FTLN_CASTD(vreinterpret_u64_u32, uint64x1_t, uint32x2_t)
__FTLN_CASTD(vreinterpret_u32_u64, uint32x2_t, uint64x1_t)
__FTLN_CASTD(vreinterpret_u64_u16, uint64x1_t, uint16x4_t)

/* Loads and stores */
inline uint8x16_t vld1q_u8(const unsigned char* p) { uint8x16_t r; __builtin_ftl_vmov(&r, p); return r; }
inline int8x16_t vld1q_s8(const signed char* p) { int8x16_t r; __builtin_ftl_vmov(&r, p); return r; }
inline uint16x8_t vld1q_u16(const unsigned short* p) { uint16x8_t r; __builtin_ftl_vmov(&r, p); return r; }
inline int16x8_t vld1q_s16(const short* p) { int16x8_t r; __builtin_ftl_vmov(&r, p); return r; }
inline uint32x4_t vld1q_u32(const unsigned int* p) { uint32x4_t r; __builtin_ftl_vmov(&r, p); return r; }
inline int32x4_t vld1q_s32(const int* p) { int32x4_t r; __builtin_ftl_vmov(&r, p); return r; }
inline uint64x2_t vld1q_u64(const unsigned long long* p) { uint64x2_t r; __builtin_ftl_vmov(&r, p); return r; }
inline int64x2_t vld1q_s64(const long long* p) { int64x2_t r; __builtin_ftl_vmov(&r, p); return r; }

inline void vst1q_u8(unsigned char* p, uint8x16_t v) { __builtin_ftl_vmov(p, &v); }
inline void vst1q_s8(signed char* p, int8x16_t v) { __builtin_ftl_vmov(p, &v); }
inline void vst1q_u16(unsigned short* p, uint16x8_t v) { __builtin_ftl_vmov(p, &v); }
inline void vst1q_s16(short* p, int16x8_t v) { __builtin_ftl_vmov(p, &v); }
inline void vst1q_u32(unsigned int* p, uint32x4_t v) { __builtin_ftl_vmov(p, &v); }
inline void vst1q_s32(int* p, int32x4_t v) { __builtin_ftl_vmov(p, &v); }
inline void vst1q_u64(unsigned long long* p, uint64x2_t v) { __builtin_ftl_vmov(p, &v); }
inline void vst1q_s64(long long* p, int64x2_t v) { __builtin_ftl_vmov(p, &v); }

inline uint8x8_t vld1_u8(const unsigned char* p) { uint8x8_t r; __builtin_memcpy(&r, p, 8); return r; }
inline int8x8_t vld1_s8(const signed char* p) { int8x8_t r; __builtin_memcpy(&r, p, 8); return r; }
inline uint16x4_t vld1_u16(const unsigned short* p) { uint16x4_t r; __builtin_memcpy(&r, p, 8); return r; }
inline int16x4_t vld1_s16(const short* p) { int16x4_t r; __builtin_memcpy(&r, p, 8); return r; }
inline uint32x2_t vld1_u32(const unsigned int* p) { uint32x2_t r; __builtin_memcpy(&r, p, 8); return r; }
inline int32x2_t vld1_s32(const int* p) { int32x2_t r; __builtin_memcpy(&r, p, 8); return r; }
inline uint64x1_t vld1_u64(const unsigned long long* p) { uint64x1_t r; __builtin_memcpy(&r, p, 8); return r; }

inline void vst1_u8(unsigned char* p, uint8x8_t v) { __builtin_memcpy(p, &v, 8); }
inline void vst1_s8(signed char* p, int8x8_t v) { __builtin_memcpy(p, &v, 8); }
inline void vst1_u16(unsigned short* p, uint16x4_t v) { __builtin_memcpy(p, &v, 8); }
inline void vst1_s16(short* p, int16x4_t v) { __builtin_memcpy(p, &v, 8); }
inline void vst1_u32(unsigned int* p, uint32x2_t v) { __builtin_memcpy(p, &v, 8); }
inline void vst1_s32(int* p, int32x2_t v) { __builtin_memcpy(p, &v, 8); }
inline void vst1_u64(unsigned long long* p, uint64x1_t v) { __builtin_memcpy(p, &v, 8); }

/* Dup / mov_n / create / combine */
inline uint8x16_t vdupq_n_u8(unsigned char x) { uint8x16_t r; __builtin_ftl_vngpr(0x4E010C00L, &r, x); return r; }
inline int8x16_t vdupq_n_s8(signed char x) { int8x16_t r; __builtin_ftl_vngpr(0x4E010C00L, &r, (unsigned char)x); return r; }
inline uint16x8_t vdupq_n_u16(unsigned short x) { uint16x8_t r; __builtin_ftl_vngpr(0x4E020C00L, &r, x); return r; }
inline int16x8_t vdupq_n_s16(short x) { int16x8_t r; __builtin_ftl_vngpr(0x4E020C00L, &r, (unsigned short)x); return r; }
inline uint32x4_t vdupq_n_u32(unsigned int x) { uint32x4_t r; __builtin_ftl_vngpr(0x4E040C00L, &r, x); return r; }
inline int32x4_t vdupq_n_s32(int x) { int32x4_t r; __builtin_ftl_vngpr(0x4E040C00L, &r, (unsigned int)x); return r; }
inline uint64x2_t vdupq_n_u64(unsigned long long x) { uint64x2_t r; __builtin_ftl_vngpr(0x4E080C00L, &r, x); return r; }
inline int64x2_t vdupq_n_s64(long long x) { int64x2_t r; __builtin_ftl_vngpr(0x4E080C00L, &r, (unsigned long long)x); return r; }

inline uint8x16_t vmovq_n_u8(unsigned char x) { return vdupq_n_u8(x); }
inline int8x16_t vmovq_n_s8(signed char x) { return vdupq_n_s8(x); }
inline uint16x8_t vmovq_n_u16(unsigned short x) { return vdupq_n_u16(x); }
inline int16x8_t vmovq_n_s16(short x) { return vdupq_n_s16(x); }
inline uint32x4_t vmovq_n_u32(unsigned int x) { return vdupq_n_u32(x); }
inline int32x4_t vmovq_n_s32(int x) { return vdupq_n_s32(x); }
inline uint64x2_t vmovq_n_u64(unsigned long long x) { return vdupq_n_u64(x); }
inline int64x2_t vmovq_n_s64(long long x) { return vdupq_n_s64(x); }

inline uint8x8_t vcreate_u8(unsigned long long x) { uint8x8_t r; __builtin_memcpy(&r, &x, 8); return r; }
inline int8x8_t vcreate_s8(unsigned long long x) { int8x8_t r; __builtin_memcpy(&r, &x, 8); return r; }
inline uint64x1_t vcreate_u64(unsigned long long x) { uint64x1_t r; __builtin_memcpy(&r, &x, 8); return r; }
inline int64x1_t vcreate_s64(unsigned long long x) { int64x1_t r; __builtin_memcpy(&r, &x, 8); return r; }

inline uint8x16_t vcombine_u8(uint8x8_t lo, uint8x8_t hi) {
  __ftl_nv128 a = __ftl_nv_from64(&lo), b = __ftl_nv_from64(&hi);
  uint8x16_t r;
  __builtin_ftl_vnop3(0x6E180400L, &r, &a, &b, &b);
  return r;
}
inline int8x16_t vcombine_s8(int8x8_t lo, int8x8_t hi) {
  __ftl_nv128 a = __ftl_nv_from64(&lo), b = __ftl_nv_from64(&hi);
  int8x16_t r;
  __builtin_ftl_vnop3(0x6E180400L, &r, &a, &b, &b);
  return r;
}

/* Arithmetic */
__FTLN_V2(vaddq_u8, uint8x16_t, uint8x16_t, uint8x16_t, 0x4E208400L)
__FTLN_V2(vaddq_s8, int8x16_t, int8x16_t, int8x16_t, 0x4E208400L)
__FTLN_V2(vaddq_u16, uint16x8_t, uint16x8_t, uint16x8_t, 0x4E608400L)
__FTLN_V2(vaddq_s16, int16x8_t, int16x8_t, int16x8_t, 0x4E608400L)
__FTLN_V2(vaddq_u32, uint32x4_t, uint32x4_t, uint32x4_t, 0x4EA08400L)
__FTLN_V2(vaddq_s32, int32x4_t, int32x4_t, int32x4_t, 0x4EA08400L)
__FTLN_V2(vaddq_u64, uint64x2_t, uint64x2_t, uint64x2_t, 0x4EE08400L)
__FTLN_V2(vaddq_s64, int64x2_t, int64x2_t, int64x2_t, 0x4EE08400L)
__FTLN_D2(vadd_u8, uint8x8_t, uint8x8_t, uint8x8_t, 0x0E208400L)

__FTLN_V2(vsubq_u8, uint8x16_t, uint8x16_t, uint8x16_t, 0x6E208400L)
__FTLN_V2(vsubq_s8, int8x16_t, int8x16_t, int8x16_t, 0x6E208400L)
__FTLN_V2(vsubq_u16, uint16x8_t, uint16x8_t, uint16x8_t, 0x6E608400L)
__FTLN_V2(vsubq_s16, int16x8_t, int16x8_t, int16x8_t, 0x6E608400L)
__FTLN_V2(vsubq_u32, uint32x4_t, uint32x4_t, uint32x4_t, 0x6EA08400L)
__FTLN_V2(vsubq_s32, int32x4_t, int32x4_t, int32x4_t, 0x6EA08400L)
__FTLN_V2(vsubq_u64, uint64x2_t, uint64x2_t, uint64x2_t, 0x6EE08400L)
__FTLN_V2(vsubq_s64, int64x2_t, int64x2_t, int64x2_t, 0x6EE08400L)

__FTLN_V2(vqaddq_u8, uint8x16_t, uint8x16_t, uint8x16_t, 0x6E200C00L)
__FTLN_V2(vqsubq_u8, uint8x16_t, uint8x16_t, uint8x16_t, 0x6E202C00L)
__FTLN_V2(vpaddq_u8, uint8x16_t, uint8x16_t, uint8x16_t, 0x4E20BC00L)

/* Bitwise */
__FTLN_V2(vandq_u8, uint8x16_t, uint8x16_t, uint8x16_t, 0x4E201C00L)
__FTLN_V2(vandq_s8, int8x16_t, int8x16_t, int8x16_t, 0x4E201C00L)
__FTLN_V2(vbicq_u8, uint8x16_t, uint8x16_t, uint8x16_t, 0x4E601C00L)
__FTLN_V2(vorrq_u8, uint8x16_t, uint8x16_t, uint8x16_t, 0x4EA01C00L)
__FTLN_V2(vornq_u8, uint8x16_t, uint8x16_t, uint8x16_t, 0x4EE01C00L)
__FTLN_V2(veorq_u8, uint8x16_t, uint8x16_t, uint8x16_t, 0x6E201C00L)
__FTLN_V2(vandq_u16, uint16x8_t, uint16x8_t, uint16x8_t, 0x4E201C00L)
__FTLN_V2(vandq_u32, uint32x4_t, uint32x4_t, uint32x4_t, 0x4E201C00L)
__FTLN_V2(vandq_u64, uint64x2_t, uint64x2_t, uint64x2_t, 0x4E201C00L)
__FTLN_V2(vorrq_u16, uint16x8_t, uint16x8_t, uint16x8_t, 0x4EA01C00L)
__FTLN_V2(vorrq_u32, uint32x4_t, uint32x4_t, uint32x4_t, 0x4EA01C00L)
__FTLN_V2(vorrq_u64, uint64x2_t, uint64x2_t, uint64x2_t, 0x4EA01C00L)
__FTLN_V2(veorq_u16, uint16x8_t, uint16x8_t, uint16x8_t, 0x6E201C00L)
__FTLN_V2(veorq_u32, uint32x4_t, uint32x4_t, uint32x4_t, 0x6E201C00L)
__FTLN_V2(veorq_u64, uint64x2_t, uint64x2_t, uint64x2_t, 0x6E201C00L)
__FTLN_V2(vbicq_u16, uint16x8_t, uint16x8_t, uint16x8_t, 0x4E601C00L)
__FTLN_V2(vbicq_u32, uint32x4_t, uint32x4_t, uint32x4_t, 0x4E601C00L)
__FTLN_V3(vbslq_u8, uint8x16_t, uint8x16_t, uint8x16_t, uint8x16_t, 0x6E601C00L)
__FTLN_V3(vbslq_u16, uint16x8_t, uint16x8_t, uint16x8_t, uint16x8_t, 0x6E601C00L)
__FTLN_V3(vbslq_u32, uint32x4_t, uint32x4_t, uint32x4_t, uint32x4_t, 0x6E601C00L)
__FTLN_V3(vdotq_s32, int32x4_t, int32x4_t, int8x16_t, int8x16_t, 0x4E809400L)
__FTLN_V3(vdotq_u32, uint32x4_t, uint32x4_t, uint8x16_t, uint8x16_t, 0x6E809400L)
__FTLN_V3(vfmaq_f32, float32x4_t, float32x4_t, float32x4_t, float32x4_t, 0x4E20CC00L)
__FTLN_V3(vfmaq_f64, float64x2_t, float64x2_t, float64x2_t, float64x2_t, 0x4E60CC00L)
__FTLN_V3(vfmsq_f32, float32x4_t, float32x4_t, float32x4_t, float32x4_t, 0x4EA0CC00L)
__FTLN_V3(vfmsq_f64, float64x2_t, float64x2_t, float64x2_t, float64x2_t, 0x4EE0CC00L)
inline float32x4_t vmlaq_f32(float32x4_t a, float32x4_t b, float32x4_t c) { return vfmaq_f32(a, b, c); }
inline float32x4_t vmlsq_f32(float32x4_t a, float32x4_t b, float32x4_t c) { return vfmsq_f32(a, b, c); }

/* dup / ld1q_dup / get_low / get_high / combine */
inline uint32x2_t vdup_n_u32(unsigned int x) {
  __ftl_nv128 r; __builtin_ftl_vngpr(0x0E040C00L, &r, x);
  uint32x2_t out; __ftl_nv_store64(&out, r); return out;
}
inline uint32x4_t vld1q_dup_u32(const unsigned int* p) { return vdupq_n_u32(*p); }
inline uint8x16_t vld1q_dup_u8(const unsigned char* p) { return vdupq_n_u8(*p); }
inline uint64x2_t vld1q_dup_u64(const unsigned long long* p) { return vdupq_n_u64(*p); }

inline uint8x8_t vget_low_u8(uint8x16_t a) { uint8x8_t r; __builtin_ftl_vst64(&r, &a); return r; }
inline uint8x8_t vget_high_u8(uint8x16_t a) { __ftl_nv128 h; __builtin_ftl_vnop2(0x6E004000L, &h, &a, &a); uint8x8_t r; __builtin_ftl_vst64(&r, &h); return r; }
inline uint16x4_t vget_low_u16(uint16x8_t a) { uint16x4_t r; __builtin_ftl_vst64(&r, &a); return r; }
inline uint16x4_t vget_high_u16(uint16x8_t a) { __ftl_nv128 h; __builtin_ftl_vnop2(0x6E004000L, &h, &a, &a); uint16x4_t r; __builtin_ftl_vst64(&r, &h); return r; }
inline uint32x2_t vget_low_u32(uint32x4_t a) { uint32x2_t r; __builtin_ftl_vst64(&r, &a); return r; }
inline uint32x2_t vget_high_u32(uint32x4_t a) { __ftl_nv128 h; __builtin_ftl_vnop2(0x6E004000L, &h, &a, &a); uint32x2_t r; __builtin_ftl_vst64(&r, &h); return r; }

inline uint32x4_t vcombine_u32(uint32x2_t lo, uint32x2_t hi) {
  __ftl_nv128 a = __ftl_nv_from64(&lo), b = __ftl_nv_from64(&hi);
  uint32x4_t r; __builtin_ftl_vnop3(0x6E180400L, &r, &a, &b, &b); return r;
}
inline uint16x8_t vcombine_u16(uint16x4_t lo, uint16x4_t hi) {
  __ftl_nv128 a = __ftl_nv_from64(&lo), b = __ftl_nv_from64(&hi);
  uint16x8_t r; __builtin_ftl_vnop3(0x6E180400L, &r, &a, &b, &b); return r;
}
inline uint64x2_t vcombine_u64(uint64x1_t lo, uint64x1_t hi) {
  __ftl_nv128 a = __ftl_nv_from64(&lo), b = __ftl_nv_from64(&hi);
  uint64x2_t r; __builtin_ftl_vnop3(0x6E180400L, &r, &a, &b, &b); return r;
}

/* rev32 / trn / uzp / mul / mlal / movn / clz / tbl4 / tbx4 / ld3q / ld4q / st3q / st4q */
__FTLN_V1(vrev32q_u16, uint16x8_t, uint16x8_t, 0x6E600800L)
__FTLN_V1(vclzq_u8, uint8x16_t, uint8x16_t, 0x6E204800L)
__FTLN_V2(vmulq_u32, uint32x4_t, uint32x4_t, uint32x4_t, 0x4EA09C00L)
inline uint64x2_t vmlal_u32(uint64x2_t a, uint32x2_t b, uint32x2_t c) {
  __ftl_nv128 vb = __ftl_nv_from64(&b), vc = __ftl_nv_from64(&c);
  uint64x2_t r; __builtin_ftl_vnop3(0x2EA08000L, &r, &a, &vb, &vc); return r;
}
inline uint64x2_t vmlal_high_u32(uint64x2_t a, uint32x4_t b, uint32x4_t c) {
  uint64x2_t r; __builtin_ftl_vnop3(0x6EA08000L, &r, &a, &b, &c); return r;
}
inline uint32x2_t vmovn_u64(uint64x2_t a) {
  __ftl_nv128 r; __builtin_ftl_vnop1(0x0EA12800L, &r, &a);
  uint32x2_t out; __ftl_nv_store64(&out, r); return out;
}
inline uint32x4x2_t vtrnq_u32(uint32x4_t a, uint32x4_t b) {
  uint32x4x2_t r;
  __builtin_ftl_vnop2(0x4E802800L, &r.val[0], &a, &b);
  __builtin_ftl_vnop2(0x4E806800L, &r.val[1], &a, &b);
  return r;
}
inline uint32x4x2_t vuzpq_u32(uint32x4_t a, uint32x4_t b) {
  uint32x4x2_t r;
  __builtin_ftl_vnop2(0x4E801800L, &r.val[0], &a, &b);
  __builtin_ftl_vnop2(0x4E805800L, &r.val[1], &a, &b);
  return r;
}
inline uint8x16_t vqtbl4q_u8(uint8x16x4_t t, uint8x16_t idx) {
  uint8x16_t r;
  __builtin_ftl_vntbl4(0x4E006380L, &r, &t.val[0], &t.val[1], &t.val[2], &t.val[3], &idx);
  return r;
}
inline uint8x16_t vqtbx4q_u8(uint8x16_t def, uint8x16x4_t t, uint8x16_t idx) {
  uint8x16_t r;
  __builtin_ftl_vntbx4(0x4E007000L, &r, &def, &t.val[0], &t.val[1], &t.val[2], &t.val[3], &idx);
  return r;
}


/* Additional reductions */
inline unsigned char vaddvq_u8(uint8x16_t a) { return (unsigned char)__builtin_ftl_vnred(0x4E31B800L, 0, &a); }
inline signed char vaddvq_s8(int8x16_t a) { return (signed char)__builtin_ftl_vnred(0x4E31B800L, 0, &a); }
inline unsigned short vaddvq_u16(uint16x8_t a) { return (unsigned short)__builtin_ftl_vnred(0x4E71B800L, 1, &a); }
inline unsigned int vaddvq_u32(uint32x4_t a) { return (unsigned int)__builtin_ftl_vnred(0x4EB1B800L, 2, &a); }
inline unsigned long long vaddvq_u64(uint64x2_t a) { return __builtin_ftl_vnred(0x5EF1B800L, 3, &a); }
inline unsigned short vaddlvq_u8(uint8x16_t a) { return (unsigned short)__builtin_ftl_vnred(0x6E303800L, 1, &a); }
inline unsigned int vaddlvq_u16(uint16x8_t a) { return (unsigned int)__builtin_ftl_vnred(0x6E703800L, 2, &a); }
inline unsigned long long vaddlvq_u32(uint32x4_t a) { return __builtin_ftl_vnred(0x6EB03800L, 3, &a); }
inline short vaddlvq_s8(int8x16_t a) { return (short)__builtin_ftl_vnred(0x4E303800L, 1, &a); }
inline int vaddlvq_s16(int16x8_t a) { return (int)__builtin_ftl_vnred(0x4E703800L, 2, &a); }

/* narrowing, pairwise, table lookup, and lane intrinsics */
__FTLN_V1(vmvnq_u8, uint8x16_t, uint8x16_t, 0x6E205800L)
__FTLN_V1(vmvnq_u16, uint16x8_t, uint16x8_t, 0x6E205800L)
__FTLN_V1(vmvnq_u32, uint32x4_t, uint32x4_t, 0x6E205800L)
__FTLN_V2(vminq_u16, uint16x8_t, uint16x8_t, uint16x8_t, 0x6E606C00L)
__FTLN_V2(vminq_u32, uint32x4_t, uint32x4_t, uint32x4_t, 0x6EA06C00L)
__FTLN_V2(vmaxq_u16, uint16x8_t, uint16x8_t, uint16x8_t, 0x6E606400L)
__FTLN_V2(vmaxq_u32, uint32x4_t, uint32x4_t, uint32x4_t, 0x6EA06400L)
__FTLN_V2(vmaxq_s16, int16x8_t, int16x8_t, int16x8_t, 0x4E606400L)
__FTLN_V2(vceqq_u16, uint16x8_t, uint16x8_t, uint16x8_t, 0x6E608C00L)
__FTLN_V2(vceqq_u32, uint32x4_t, uint32x4_t, uint32x4_t, 0x6EA08C00L)
__FTLN_V2(vcgeq_u16, uint16x8_t, uint16x8_t, uint16x8_t, 0x6E603C00L)
__FTLN_V2(vcgeq_u32, uint32x4_t, uint32x4_t, uint32x4_t, 0x6EA03C00L)
__FTLN_V2(vcgtq_u32, uint32x4_t, uint32x4_t, uint32x4_t, 0x6EA03400L)
__FTLN_V2(vcgtq_s16, uint16x8_t, int16x8_t, int16x8_t, 0x4E603400L)
inline uint16x8_t vcltq_s16(int16x8_t a, int16x8_t b) { return vcgtq_s16(b, a); }
inline uint16x8_t vcleq_u16(uint16x8_t a, uint16x8_t b) { return vcgeq_u16(b, a); }
__FTLN_V1(vpaddlq_u8, uint16x8_t, uint8x16_t, 0x6E202800L)
__FTLN_V1(vpaddlq_u16, uint32x4_t, uint16x8_t, 0x6E602800L)
__FTLN_V1(vpaddlq_u32, uint64x2_t, uint32x4_t, 0x6EA02800L)
__FTLN_D1(vrev16_u8, uint8x8_t, uint8x8_t, 0x0E201800L)
__FTLN_V1(vrev16q_u8, uint8x16_t, uint8x16_t, 0x4E201800L)
inline uint8x16x2_t vld1q_u8_x2(const unsigned char* p) {
  uint8x16x2_t r;
  r.val[0] = vld1q_u8(p); r.val[1] = vld1q_u8(p + 16);
  return r;
}
inline uint8x16x3_t vld1q_u8_x3(const unsigned char* p) {
  uint8x16x3_t r;
  r.val[0] = vld1q_u8(p); r.val[1] = vld1q_u8(p + 16); r.val[2] = vld1q_u8(p + 32);
  return r;
}
inline uint8x16x4_t vld1q_u8_x4(const unsigned char* p) {
  uint8x16x4_t r;
  r.val[0] = vld1q_u8(p); r.val[1] = vld1q_u8(p + 16); r.val[2] = vld1q_u8(p + 32); r.val[3] = vld1q_u8(p + 48);
  return r;
}
inline uint16x8_t vmovl_u8(uint8x8_t a) {
  __ftl_nv128 va = __ftl_nv_from64(&a);
  uint16x8_t r; __builtin_ftl_vnop1(0x2F08A400L, &r, &va); return r;
}
inline uint32x4_t vmovl_u16(uint16x4_t a) {
  __ftl_nv128 va = __ftl_nv_from64(&a);
  uint32x4_t r; __builtin_ftl_vnop1(0x2F10A400L, &r, &va); return r;
}
inline int16x8_t vpadalq_s8(int16x8_t acc, int8x16_t a) {
  int16x8_t r; __builtin_ftl_vnop3(0x4E206800L, &r, &acc, &a, &a); return r;
}
inline uint16x8_t vpadalq_u8(uint16x8_t acc, uint8x16_t a) {
  uint16x8_t r; __builtin_ftl_vnop3(0x6E206800L, &r, &acc, &a, &a); return r;
}
__FTLN_V2(vzip1q_u16, uint16x8_t, uint16x8_t, uint16x8_t, 0x4E403800L)
__FTLN_V2(vzip2q_u16, uint16x8_t, uint16x8_t, uint16x8_t, 0x4E407800L)
__FTLN_V2(vrhaddq_u8, uint8x16_t, uint8x16_t, uint8x16_t, 0x6E201400L)
inline uint8x16x2_t vzipq_u8(uint8x16_t a, uint8x16_t b) {
  uint8x16x2_t r;
  __builtin_ftl_vnop2(0x4E003800L, &r.val[0], &a, &b);
  __builtin_ftl_vnop2(0x4E007800L, &r.val[1], &a, &b);
  return r;
}
inline uint16x8x2_t vzipq_u16(uint16x8_t a, uint16x8_t b) {
  uint16x8x2_t r;
  __builtin_ftl_vnop2(0x4E403800L, &r.val[0], &a, &b);
  __builtin_ftl_vnop2(0x4E407800L, &r.val[1], &a, &b);
  return r;
}
__FTLN_D2(vand_u8, uint8x8_t, uint8x8_t, uint8x8_t, 0x0E201C00L)
__FTLN_D2(vand_u16, uint16x4_t, uint16x4_t, uint16x4_t, 0x0E201C00L)
__FTLN_D2(vbic_u16, uint16x4_t, uint16x4_t, uint16x4_t, 0x0E601C00L)
__FTLN_V2(vorrq_s8, int8x16_t, int8x16_t, int8x16_t, 0x4EA01C00L)
__FTLN_V1(vcltzq_s32, uint32x4_t, int32x4_t, 0x4EA0A800L)
inline signed char vminvq_s8(int8x16_t a) { return (signed char)__builtin_ftl_vnred(0x4E31A800L, 0, &a); }
inline unsigned int vminvq_u32(uint32x4_t a) { return (unsigned int)__builtin_ftl_vnred(0x6EB1A800L, 2, &a); }
__FTLN_V1(vmovl_high_u16, uint32x4_t, uint16x8_t, 0x6F10A400L)
inline uint8x16_t vmovn_high_u16(uint8x8_t lo, uint16x8_t hi) {
  __ftl_nv128 vlo = __ftl_nv_from64(&lo);
  uint8x16_t r; __builtin_ftl_vnop3(0x4E212800L, &r, &vlo, &hi, &hi); return r;
}
__FTLN_V2(vzip1q_u8, uint8x16_t, uint8x16_t, uint8x16_t, 0x4E003800L)
__FTLN_V2(vzip2q_u8, uint8x16_t, uint8x16_t, uint8x16_t, 0x4E007800L)
__FTLN_D2(vzip1_u8, uint8x8_t, uint8x8_t, uint8x8_t, 0x0E003800L)
__FTLN_V2(vuzp1q_u16, uint16x8_t, uint16x8_t, uint16x8_t, 0x4E401800L)
__FTLN_V1(vceqzq_u32, uint32x4_t, uint32x4_t, 0x4EA09800L)
inline uint16x4x2_t vzip_u16(uint16x4_t a, uint16x4_t b) {
  __ftl_nv128 va = __ftl_nv_from64(&a), vb = __ftl_nv_from64(&b), r0, r1;
  __builtin_ftl_vnop2(0x0E403800L, &r0, &va, &vb);
  __builtin_ftl_vnop2(0x0E407800L, &r1, &va, &vb);
  uint16x4x2_t out;
  __ftl_nv_store64(&out.val[0], r0); __ftl_nv_store64(&out.val[1], r1);
  return out;
}
inline uint8x8x2_t vzip_u8(uint8x8_t a, uint8x8_t b) {
  __ftl_nv128 va = __ftl_nv_from64(&a), vb = __ftl_nv_from64(&b), r0, r1;
  __builtin_ftl_vnop2(0x0E003800L, &r0, &va, &vb);
  __builtin_ftl_vnop2(0x0E007800L, &r1, &va, &vb);
  uint8x8x2_t out;
  __ftl_nv_store64(&out.val[0], r0); __ftl_nv_store64(&out.val[1], r1);
  return out;
}
inline uint32x4x2_t vld1q_u32_x2(const unsigned int* p) {
  uint32x4x2_t r; r.val[0] = vld1q_u32(p); r.val[1] = vld1q_u32(p + 4); return r;
}

inline uint8x8_t vqtbl4_u8(uint8x16x4_t t, uint8x8_t idx) {
  __ftl_nv128 vidx = __ftl_nv_from64(&idx), lo, hi;
  __builtin_ftl_vntbl2(0x0E002000L, &lo, &t.val[0], &t.val[1], &vidx);
  uint8x16_t vidx2 = vsubq_u8(*(uint8x16_t*)&vidx, vdupq_n_u8(32));
  __builtin_ftl_vntbl2(0x0E002000L, &hi, &t.val[2], &t.val[3], &vidx2);
  uint8x16_t both = vorrq_u8(*(uint8x16_t*)&lo, *(uint8x16_t*)&hi);
  return vget_low_u8(both);
}
inline uint8x8_t vdup_n_u8(unsigned char x) {
  __ftl_nv128 r; __builtin_ftl_vngpr(0x0E010C00L, &r, x);
  uint8x8_t out; __ftl_nv_store64(&out, r); return out;
}

inline uint8x8x3_t vld3_u8(const unsigned char* p) {
  uint8x8x3_t r;
  unsigned char b0[8], b1[8], b2[8];
  for (int i = 0; i < 8; ++i) { b0[i] = p[3 * i]; b1[i] = p[3 * i + 1]; b2[i] = p[3 * i + 2]; }
  r.val[0] = vld1_u8(b0); r.val[1] = vld1_u8(b1); r.val[2] = vld1_u8(b2);
  return r;
}
inline void vst4_u8(unsigned char* p, uint8x8x4_t v) {
  unsigned char b0[8], b1[8], b2[8], b3[8];
  vst1_u8(b0, v.val[0]); vst1_u8(b1, v.val[1]); vst1_u8(b2, v.val[2]); vst1_u8(b3, v.val[3]);
  for (int i = 0; i < 8; ++i) { p[4 * i] = b0[i]; p[4 * i + 1] = b1[i]; p[4 * i + 2] = b2[i]; p[4 * i + 3] = b3[i]; }
}
inline uint16x4_t vmov_n_u16(unsigned short x) {
  __ftl_nv128 r; __builtin_ftl_vngpr(0x0E020C00L, &r, x);
  uint16x4_t out; __ftl_nv_store64(&out, r); return out;
}
inline uint8x16_t vqmovn_high_u16(uint8x8_t lo, uint16x8_t hi) {
  __ftl_nv128 vlo = __ftl_nv_from64(&lo);
  uint8x16_t r; __builtin_ftl_vnop3(0x6E214800L, &r, &vlo, &hi, &hi); return r;
}
inline unsigned short vmaxvq_u16(uint16x8_t a) {
  return (unsigned short)__builtin_ftl_vnred(0x6E70A800L, 1, &a);
}
__FTLN_V2(vuzp2q_u16, uint16x8_t, uint16x8_t, uint16x8_t, 0x4E405800L)
inline uint16x4_t vmovn_u32(uint32x4_t a) {
  __ftl_nv128 r; __builtin_ftl_vnop1(0x0E612800L, &r, &a);
  uint16x4_t out; __ftl_nv_store64(&out, r); return out;
}
inline uint8x8_t vqmovn_u16(uint16x8_t a) {
  __ftl_nv128 r; __builtin_ftl_vnop1(0x2E214800L, &r, &a);
  uint8x8_t out; __ftl_nv_store64(&out, r); return out;
}
inline uint16x4_t vqmovn_u32(uint32x4_t a) {
  __ftl_nv128 r; __builtin_ftl_vnop1(0x2E614800L, &r, &a);
  uint16x4_t out; __ftl_nv_store64(&out, r); return out;
}
__FTLN_V2(vuzp1q_u8, uint8x16_t, uint8x16_t, uint8x16_t, 0x4E001800L)
__FTLN_V2(vuzp2q_u8, uint8x16_t, uint8x16_t, uint8x16_t, 0x4E005800L)
inline void vst2_u16(unsigned short* p, uint16x4x2_t v) {
  unsigned short a[4], b[4];
  __builtin_memcpy(a, &v.val[0], 8); __builtin_memcpy(b, &v.val[1], 8);
  for (int i = 0; i < 4; ++i) { p[2 * i] = a[i]; p[2 * i + 1] = b[i]; }
}
inline void vst2q_u16(unsigned short* p, uint16x8x2_t v) {
  unsigned short a[8], b[8];
  vst1q_u16(a, v.val[0]); vst1q_u16(b, v.val[1]);
  for (int i = 0; i < 8; ++i) { p[2 * i] = a[i]; p[2 * i + 1] = b[i]; }
}

/* Comparisons */
__FTLN_V2(vceqq_u8, uint8x16_t, uint8x16_t, uint8x16_t, 0x6E208C00L)
__FTLN_V2(vceqq_s8, uint8x16_t, int8x16_t, int8x16_t, 0x6E208C00L)
__FTLN_V2(vcgeq_u8, uint8x16_t, uint8x16_t, uint8x16_t, 0x6E203C00L)
__FTLN_V2(vcgeq_s8, uint8x16_t, int8x16_t, int8x16_t, 0x4E203C00L)
inline uint8x16_t vcleq_u8(uint8x16_t a, uint8x16_t b) { return vcgeq_u8(b, a); }
inline uint8x16_t vcleq_s8(int8x16_t a, int8x16_t b) { return vcgeq_s8(b, a); }
__FTLN_V1(vcltzq_s8, uint8x16_t, int8x16_t, 0x4E20A800L)
__FTLN_V2(vcgtq_u8, uint8x16_t, uint8x16_t, uint8x16_t, 0x6E203400L)
__FTLN_V2(vcgtq_s8, uint8x16_t, int8x16_t, int8x16_t, 0x4E203400L)
inline uint8x16_t vcltq_u8(uint8x16_t a, uint8x16_t b) { return vcgtq_u8(b, a); }
inline uint8x16_t vcltq_s8(int8x16_t a, int8x16_t b) { return vcgtq_s8(b, a); }
__FTLN_V2(vcgtq_u16, uint16x8_t, uint16x8_t, uint16x8_t, 0x6E603400L)
inline uint16x8_t vcltq_u16(uint16x8_t a, uint16x8_t b) { return vcgtq_u16(b, a); }
__FTLN_V1(vcgtzq_s8, uint8x16_t, int8x16_t, 0x4E208800L)
__FTLN_V2(vtstq_u8, uint8x16_t, uint8x16_t, uint8x16_t, 0x4E208C00L)

/* Min / max */
__FTLN_V2(vmaxq_s8, int8x16_t, int8x16_t, int8x16_t, 0x4E206400L)
__FTLN_V2(vmaxq_u8, uint8x16_t, uint8x16_t, uint8x16_t, 0x6E206400L)
__FTLN_V2(vminq_s8, int8x16_t, int8x16_t, int8x16_t, 0x4E206C00L)
__FTLN_V2(vminq_u8, uint8x16_t, uint8x16_t, uint8x16_t, 0x6E206C00L)

/* Horizontal reductions */
inline unsigned char vaddv_u8(uint8x8_t a) {
  __ftl_nv128 v = __ftl_nv_from64(&a);
  return (unsigned char)__builtin_ftl_vnred(0x0E31B800L, 0, &v);
}
inline unsigned int vmaxvq_u32(uint32x4_t a) {
  return (unsigned int)__builtin_ftl_vnred(0x6EB0A800L, 2, &a);
}
inline unsigned char vmaxvq_u8(uint8x16_t a) {
  return (unsigned char)__builtin_ftl_vnred(0x6E30A800L, 0, &a);
}
inline unsigned short vminvq_u16(uint16x8_t a) {
  return (unsigned short)__builtin_ftl_vnred(0x6E71A800L, 1, &a);
}
inline unsigned char vminvq_u8(uint8x16_t a) {
  return (unsigned char)__builtin_ftl_vnred(0x6E31A800L, 0, &a);
}

/* Misc unary / narrow / carryless mul / tbl */
__FTLN_D1(vcnt_u8, uint8x8_t, uint8x8_t, 0x0E205800L)
__FTLN_V1(vcntq_u8, uint8x16_t, uint8x16_t, 0x4E205800L)
__FTLN_V1(vrev64q_u8, uint8x16_t, uint8x16_t, 0x4E200800L)

inline uint8x8_t vmovn_u16(uint16x8_t a) {
  __ftl_nv128 r;
  __builtin_ftl_vnop1(0x0E212800L, &r, &a);
  uint8x8_t out;
  __ftl_nv_store64(&out, r);
  return out;
}

inline uint8x8_t vqtbl1_u8(uint8x16_t t, uint8x8_t idx) {
  __ftl_nv128 i = __ftl_nv_from64(&idx), r;
  __builtin_ftl_vnop2(0x0E000000L, &r, &t, &i);
  uint8x8_t out;
  __ftl_nv_store64(&out, r);
  return out;
}
__FTLN_V2(vqtbl1q_u8, uint8x16_t, uint8x16_t, uint8x16_t, 0x4E000000L)
__FTLN_V2(vqtbl1q_s8, int8x16_t, int8x16_t, uint8x16_t, 0x4E000000L)
__FTLN_V3(vqtbx1q_u8, uint8x16_t, uint8x16_t, uint8x16_t, uint8x16_t, 0x4E001000L)
inline uint8x16_t vqtbl2q_u8(uint8x16x2_t t, uint8x16_t idx) {
  uint8x16_t r;
  __builtin_ftl_vntbl2(0x4E002000L, &r, &t.val[0], &t.val[1], &idx);
  return r;
}

inline poly128_t vmull_p64(poly64_t a, poly64_t b) {
  __ftl_nv128 va = __ftl_nv_from64(&a), vb = __ftl_nv_from64(&b);
  poly128_t r;
  __builtin_ftl_vnop2(0x0EE0E000L, &r, &va, &vb);
  return r;
}

/* MLA / SQDMULH by scalar */
inline int32x2_t vmla_n_s32(int32x2_t a, int32x2_t b, int c) {
  __ftl_nv128 va = __ftl_nv_from64(&a), vb = __ftl_nv_from64(&b), vc, r;
  __builtin_ftl_vngpr(0x4E040C00L, &vc, (unsigned int)c);
  __builtin_ftl_vnop3(0x0EA09400L, &r, &va, &vb, &vc);
  int32x2_t out;
  __ftl_nv_store64(&out, r);
  return out;
}
inline int16x8_t vmlaq_n_s16(int16x8_t a, int16x8_t b, short c) {
  int16x8_t vc = vdupq_n_s16(c), r;
  __builtin_ftl_vnop3(0x4E609400L, &r, &a, &b, &vc);
  return r;
}
inline int32x4_t vmlaq_n_s32(int32x4_t a, int32x4_t b, int c) {
  int32x4_t vc = vdupq_n_s32(c), r;
  __builtin_ftl_vnop3(0x4EA09400L, &r, &a, &b, &vc);
  return r;
}
inline int32x2_t vqdmulh_n_s32(int32x2_t a, int b) {
  __ftl_nv128 va = __ftl_nv_from64(&a), vb, r;
  __builtin_ftl_vngpr(0x4E040C00L, &vb, (unsigned int)b);
  __builtin_ftl_vnop2(0x0EA0B400L, &r, &va, &vb);
  int32x2_t out;
  __ftl_nv_store64(&out, r);
  return out;
}
inline int16x8_t vqdmulhq_n_s16(int16x8_t a, short b) {
  int16x8_t vb = vdupq_n_s16(b), r;
  __builtin_ftl_vnop2(0x4E60B400L, &r, &a, &vb);
  return r;
}
inline int32x4_t vqdmulhq_n_s32(int32x4_t a, int b) {
  int32x4_t vb = vdupq_n_s32(b), r;
  __builtin_ftl_vnop2(0x4EA0B400L, &r, &a, &vb);
  return r;
}

#endif
