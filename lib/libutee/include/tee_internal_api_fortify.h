/* SPDX-License-Identifier: BSD-2-Clause */
/* TA call-site C-object capacity checks. Preserve the out-of-line ABI. */
#ifndef TEE_INTERNAL_API_FORTIFY_H
#define TEE_INTERNAL_API_FORTIFY_H

#if defined(__clang__)
#if !__has_extension(overloadable_unmarked) || \
	!__has_attribute(pass_object_size)
#define __utee_fortify_unavailable
#endif
#endif

#if (defined(__GNUC__) || defined(__clang__)) && \
	!defined(__utee_fortify_unavailable) && \
	!defined(__OPTEE_LIBUTEE_INTERNAL) && \
	!defined(__OPTEE_DISABLE_TA_API_FORTIFY) && \
	(!defined(__cplusplus) || __cplusplus >= 201103L)

#include <util.h>

/* Reject a known overlong output before entering libutee. */
#define __utee_fail() do { \
	TEE_Panic(TEE_ERROR_BAD_PARAMETERS); \
	__builtin_unreachable(); \
} while (0)

#define __utee_check_bytes(p, n) do { \
	size_t __utee_bos = __builtin_object_size((p), 0); \
	if (__utee_bos != (size_t)-1 && \
	    (size_t)(n) > __utee_bos) \
		__utee_fail(); \
} while (0)

#define __utee_check_words(p, n) do { \
	size_t __utee_bos = __builtin_object_size((p), 0); \
	if (__utee_bos != (size_t)-1 && \
	    (size_t)(n) > __utee_bos / sizeof(uint32_t)) \
		__utee_fail(); \
} while (0)

/*
 * Clang's pass_object_size carries the caller's bound into the wrapper.
 * GCC evaluates object_size after substituting the inlined arguments.
 */
#define __utee_fortify_attribute(...) __attribute__((__VA_ARGS__))

#if defined(__clang__)
#define __utee_fortify_storage static
#define __utee_fortify_attrs __utee_fortify_attribute(overloadable, unused)
#define __utee_pos0 __attribute__((pass_object_size(0)))
#else
#define __utee_fortify_storage extern
#define __utee_fortify_attrs __utee_fortify_attribute(always_inline, gnu_inline)
#define __utee_pos0
#endif

/* Keep the file-scope declaration grouped for checkpatch. */
#define __utee_fortify_decl(decl) decl

#define __utee_fortify_declare_real(fn) \
	__utee_fortify_decl(extern __typeof__(fn) \
			    __utee_fortify_real_##fn __asm__(TO_STR(fn)))

__utee_fortify_declare_real(TEE_MemMove);
__utee_fortify_declare_real(TEE_MemFill);
__utee_fortify_declare_real(TEE_ReadObjectData);
__utee_fortify_declare_real(TEE_GenerateRandom);
__utee_fortify_declare_real(TEE_BigIntInit);
__utee_fortify_declare_real(TEE_BigIntInitFMM);

#undef __utee_fortify_declare_real
#undef __utee_fortify_decl

#if __OPTEE_CORE_API_COMPAT_1_1
#define __utee_fortify_size_t uint32_t
#else
#define __utee_fortify_size_t size_t
#endif

__utee_fortify_storage
inline __utee_fortify_attrs void
TEE_MemMove(void * const dest __utee_pos0,
	    const void *src,
	    __utee_fortify_size_t size)
{
	__utee_check_bytes(dest, size);
	__utee_fortify_real_TEE_MemMove(dest, src, size);
}

__utee_fortify_storage
inline __utee_fortify_attrs void
TEE_MemFill(void * const buff __utee_pos0,
	    uint32_t x,
	    __utee_fortify_size_t size)
{
	__utee_check_bytes(buff, size);
	__utee_fortify_real_TEE_MemFill(buff, x, size);
}

__utee_fortify_storage
inline __utee_fortify_attrs TEE_Result
TEE_ReadObjectData(TEE_ObjectHandle object,
		   void * const buffer __utee_pos0,
		   __utee_fortify_size_t size,
		   __utee_fortify_size_t *count)
{
	__utee_check_bytes(buffer, size);
	return __utee_fortify_real_TEE_ReadObjectData(object,
						      buffer,
						      size,
						      count);
}

__utee_fortify_storage
inline __utee_fortify_attrs void
TEE_GenerateRandom(void * const randomBuffer __utee_pos0,
		   __utee_fortify_size_t randomBufferLen)
{
	__utee_check_bytes(randomBuffer, randomBufferLen);
	__utee_fortify_real_TEE_GenerateRandom(randomBuffer, randomBufferLen);
}

__utee_fortify_storage
inline __utee_fortify_attrs void
TEE_BigIntInit(TEE_BigInt * const bigInt __utee_pos0, size_t len)
{
	__utee_check_words(bigInt, len);
	__utee_fortify_real_TEE_BigIntInit(bigInt, len);
}

__utee_fortify_storage
inline __utee_fortify_attrs void
TEE_BigIntInitFMM(TEE_BigIntFMM * const bigIntFMM __utee_pos0,
		  __utee_fortify_size_t len)
{
	__utee_check_words(bigIntFMM, len);
	__utee_fortify_real_TEE_BigIntInitFMM(bigIntFMM, len);
}

#undef __utee_fortify_size_t

#undef __utee_pos0
#undef __utee_fortify_attrs
#undef __utee_fortify_storage
#undef __utee_fortify_attribute
#undef __utee_check_words
#undef __utee_check_bytes
#undef __utee_fail

#endif /* TA API fortify enabled */
#endif /* TEE_INTERNAL_API_FORTIFY_H */
