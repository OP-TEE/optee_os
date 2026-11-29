/* SPDX-License-Identifier: BSD-2-Clause */
/* TA call-site C-object capacity checks. Preserve the out-of-line ABI. */
#ifndef TEE_INTERNAL_API_FORTIFY_H
#define TEE_INTERNAL_API_FORTIFY_H

#if defined(__clang__)
#if !__has_extension(overloadable_unmarked) || \
	!__has_attribute(pass_object_size)
#define __ta_fortify_unavailable
#endif
#endif

#if (defined(__GNUC__) || defined(__clang__)) && \
	!defined(__ta_fortify_unavailable) && \
	!defined(__OPTEE_LIBUTEE_INTERNAL) && \
	!defined(__OPTEE_DISABLE_TA_API_FORTIFY) && \
	(!defined(__cplusplus) || __cplusplus >= 201103L)

/* Reject a known overlong output before entering libutee. */
#define __ta_fail() do { \
	TEE_Panic(TEE_ERROR_BAD_PARAMETERS); \
	__builtin_unreachable(); \
} while (0)

#define __ta_check_bytes(p, n) do { \
	size_t __ta_bos = __builtin_object_size((p), 0); \
	if (__ta_bos != (size_t)-1 && \
	    (size_t)(n) > __ta_bos) \
		__ta_fail(); \
} while (0)

#define __ta_check_words(p, n) do { \
	size_t __ta_bos = __builtin_object_size((p), 0); \
	if (__ta_bos != (size_t)-1 && \
	    (size_t)(n) > __ta_bos / sizeof(uint32_t)) \
		__ta_fail(); \
} while (0)

/*
 * Clang's pass_object_size carries the caller's bound into the wrapper.
 * GCC evaluates object_size after substituting the inlined arguments.
 */
#define __ta_fortify_attribute(...) __attribute__((__VA_ARGS__))

#if defined(__clang__)
#define __ta_fortify_storage static
#define __ta_fortify_attrs __ta_fortify_attribute(overloadable, unused)
#define __ta_pos0 __attribute__((pass_object_size(0)))
#else
#define __ta_fortify_storage extern
#define __ta_fortify_attrs __ta_fortify_attribute(always_inline, gnu_inline)
#define __ta_pos0
#endif

#if __OPTEE_CORE_API_COMPAT_1_1

/* GP 1.1 public aliases select the __GP11 entry points. */

extern void
__ta_real_TEE_MemMove(void *dest, const void *src, uint32_t size)
	__asm__("__GP11_TEE_MemMove");

extern void
__ta_real_TEE_MemFill(void *buff, uint32_t x, uint32_t size)
	__asm__("__GP11_TEE_MemFill");

extern TEE_Result
__ta_real_TEE_ReadObjectData(TEE_ObjectHandle object,
			     void *buffer,
			     uint32_t size,
			     uint32_t *count)
	__asm__("__GP11_TEE_ReadObjectData");

extern void
__ta_real_TEE_GenerateRandom(void *randomBuffer, uint32_t randomBufferLen)
	__asm__("__GP11_TEE_GenerateRandom");

extern void
__ta_real_TEE_BigIntInit(TEE_BigInt *bigInt, size_t len)
	__asm__("TEE_BigIntInit");

extern void
__ta_real_TEE_BigIntInitFMM(TEE_BigIntFMM *bigIntFMM, uint32_t len)
	__asm__("__GP11_TEE_BigIntInitFMM");

__ta_fortify_storage inline __ta_fortify_attrs void
__GP11_TEE_MemMove(void * const dest __ta_pos0, const void *src, uint32_t size)
{
	__ta_check_bytes(dest, size);
	__ta_real_TEE_MemMove(dest, src, size);
}

__ta_fortify_storage inline __ta_fortify_attrs void
__GP11_TEE_MemFill(void * const buff __ta_pos0, uint32_t x, uint32_t size)
{
	__ta_check_bytes(buff, size);
	__ta_real_TEE_MemFill(buff, x, size);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
__GP11_TEE_ReadObjectData(TEE_ObjectHandle object,
			  void * const buffer __ta_pos0,
			  uint32_t size,
			  uint32_t *count)
{
	__ta_check_bytes(buffer, size);
	return __ta_real_TEE_ReadObjectData(object, buffer, size, count);
}

__ta_fortify_storage inline __ta_fortify_attrs void
__GP11_TEE_GenerateRandom(void * const randomBuffer __ta_pos0,
			  uint32_t randomBufferLen)
{
	__ta_check_bytes(randomBuffer, randomBufferLen);
	__ta_real_TEE_GenerateRandom(randomBuffer, randomBufferLen);
}

__ta_fortify_storage inline __ta_fortify_attrs void
TEE_BigIntInit(TEE_BigInt * const bigInt __ta_pos0, size_t len)
{
	__ta_check_words(bigInt, len);
	__ta_real_TEE_BigIntInit(bigInt, len);
}

__ta_fortify_storage inline __ta_fortify_attrs void
__GP11_TEE_BigIntInitFMM(TEE_BigIntFMM * const bigIntFMM __ta_pos0,
			 uint32_t len)
{
	__ta_check_words(bigIntFMM, len);
	__ta_real_TEE_BigIntInitFMM(bigIntFMM, len);
}

#else /* Current API */

extern void
__ta_real_TEE_MemMove(void *dest, const void *src, size_t size)
	__asm__("TEE_MemMove");

extern void
__ta_real_TEE_MemFill(void *buff, uint32_t x, size_t size)
	__asm__("TEE_MemFill");

extern TEE_Result
__ta_real_TEE_ReadObjectData(TEE_ObjectHandle object,
			     void *buffer,
			     size_t size,
			     size_t *count)
	__asm__("TEE_ReadObjectData");

extern void
__ta_real_TEE_GenerateRandom(void *randomBuffer, size_t randomBufferLen)
	__asm__("TEE_GenerateRandom");

extern void
__ta_real_TEE_BigIntInit(TEE_BigInt *bigInt, size_t len)
	__asm__("TEE_BigIntInit");

extern void
__ta_real_TEE_BigIntInitFMM(TEE_BigIntFMM *bigIntFMM, size_t len)
	__asm__("TEE_BigIntInitFMM");

__ta_fortify_storage inline __ta_fortify_attrs void
TEE_MemMove(void * const dest __ta_pos0, const void *src, size_t size)
{
	__ta_check_bytes(dest, size);
	__ta_real_TEE_MemMove(dest, src, size);
}

__ta_fortify_storage inline __ta_fortify_attrs void
TEE_MemFill(void * const buff __ta_pos0, uint32_t x, size_t size)
{
	__ta_check_bytes(buff, size);
	__ta_real_TEE_MemFill(buff, x, size);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
TEE_ReadObjectData(TEE_ObjectHandle object,
		   void * const buffer __ta_pos0,
		   size_t size,
		   size_t *count)
{
	__ta_check_bytes(buffer, size);
	return __ta_real_TEE_ReadObjectData(object, buffer, size, count);
}

__ta_fortify_storage inline __ta_fortify_attrs void
TEE_GenerateRandom(void * const randomBuffer __ta_pos0, size_t randomBufferLen)
{
	__ta_check_bytes(randomBuffer, randomBufferLen);
	__ta_real_TEE_GenerateRandom(randomBuffer, randomBufferLen);
}

__ta_fortify_storage inline __ta_fortify_attrs void
TEE_BigIntInit(TEE_BigInt * const bigInt __ta_pos0, size_t len)
{
	__ta_check_words(bigInt, len);
	__ta_real_TEE_BigIntInit(bigInt, len);
}

__ta_fortify_storage inline __ta_fortify_attrs void
TEE_BigIntInitFMM(TEE_BigIntFMM * const bigIntFMM __ta_pos0, size_t len)
{
	__ta_check_words(bigIntFMM, len);
	__ta_real_TEE_BigIntInitFMM(bigIntFMM, len);
}

#endif /* __OPTEE_CORE_API_COMPAT_1_1 */

#undef __ta_pos0
#undef __ta_fortify_attrs
#undef __ta_fortify_storage
#undef __ta_fortify_attribute
#undef __ta_check_words
#undef __ta_check_bytes
#undef __ta_fail

#endif /* TA API fortify enabled */
#endif /* TEE_INTERNAL_API_FORTIFY_H */
