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
__utee_fortify_declare_real(TEE_GetPropertyAsString);
__utee_fortify_declare_real(TEE_GetPropertyAsBinaryBlock);
__utee_fortify_declare_real(TEE_GetPropertyName);
__utee_fortify_declare_real(TEE_GetObjectBufferAttribute);
__utee_fortify_declare_real(TEE_GetOperationInfoMultiple);
__utee_fortify_declare_real(TEE_DigestDoFinal);
__utee_fortify_declare_real(TEE_DigestExtract);
__utee_fortify_declare_real(TEE_CipherUpdate);
__utee_fortify_declare_real(TEE_CipherDoFinal);
__utee_fortify_declare_real(TEE_MACComputeFinal);
__utee_fortify_declare_real(TEE_AEUpdate);
__utee_fortify_declare_real(TEE_AEEncryptFinal);
__utee_fortify_declare_real(TEE_AEDecryptFinal);
__utee_fortify_declare_real(TEE_AsymmetricEncrypt);
__utee_fortify_declare_real(TEE_AsymmetricDecrypt);
__utee_fortify_declare_real(TEE_AsymmetricSignDigest);
__utee_fortify_declare_real(TEE_BigIntConvertToOctetString);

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

__utee_fortify_storage
inline __utee_fortify_attrs TEE_Result
TEE_GetPropertyAsString(TEE_PropSetHandle propset,
			const char *name,
			char * const valueBuffer __utee_pos0,
			__utee_fortify_size_t *valueBufferLen)
{
	if (valueBufferLen)
		__utee_check_bytes(valueBuffer, *valueBufferLen);
	return __utee_fortify_real_TEE_GetPropertyAsString(propset,
							   name,
							   valueBuffer,
							   valueBufferLen);
}

__utee_fortify_storage
inline __utee_fortify_attrs TEE_Result
TEE_GetPropertyAsBinaryBlock(TEE_PropSetHandle propset,
			     const char *name,
			     void * const valueBuffer __utee_pos0,
			     __utee_fortify_size_t *valueBufferLen)
{
	if (valueBufferLen)
		__utee_check_bytes(valueBuffer, *valueBufferLen);
	return __utee_fortify_real_TEE_GetPropertyAsBinaryBlock(propset,
								name,
								valueBuffer,
								valueBufferLen);
}

__utee_fortify_storage
inline __utee_fortify_attrs TEE_Result
TEE_GetPropertyName(TEE_PropSetHandle enumerator,
		    void * const nameBuffer __utee_pos0,
		    __utee_fortify_size_t *nameBufferLen)
{
	if (nameBufferLen)
		__utee_check_bytes(nameBuffer, *nameBufferLen);
	return __utee_fortify_real_TEE_GetPropertyName(enumerator,
						       nameBuffer,
						       nameBufferLen);
}

__utee_fortify_storage
inline __utee_fortify_attrs TEE_Result
TEE_GetObjectBufferAttribute(TEE_ObjectHandle object,
			     uint32_t attributeID,
			     void * const buffer __utee_pos0,
			     __utee_fortify_size_t *size)
{
	if (size)
		__utee_check_bytes(buffer, *size);
	return __utee_fortify_real_TEE_GetObjectBufferAttribute(object,
								attributeID,
								buffer,
								size);
}

__utee_fortify_storage
inline __utee_fortify_attrs TEE_Result
TEE_GetOperationInfoMultiple(TEE_OperationHandle operation,
			     TEE_OperationInfoMultiple * const info __utee_pos0,
			     __utee_fortify_size_t *operationSize)
{
	if (operationSize)
		__utee_check_bytes(info, *operationSize);
	return __utee_fortify_real_TEE_GetOperationInfoMultiple(operation,
								info,
								operationSize);
}

__utee_fortify_storage
inline __utee_fortify_attrs TEE_Result
TEE_DigestDoFinal(TEE_OperationHandle operation,
		  const void *chunk,
		  __utee_fortify_size_t chunkLen,
		  void * const hash __utee_pos0,
		  __utee_fortify_size_t *hashLen)
{
	if (hashLen)
		__utee_check_bytes(hash, *hashLen);
	return __utee_fortify_real_TEE_DigestDoFinal(operation,
						     chunk,
						     chunkLen,
						     hash,
						     hashLen);
}

__utee_fortify_storage
inline __utee_fortify_attrs TEE_Result
TEE_DigestExtract(TEE_OperationHandle operation,
		  void * const hash __utee_pos0,
		  size_t *hashLen)
{
	if (hashLen)
		__utee_check_bytes(hash, *hashLen);
	return __utee_fortify_real_TEE_DigestExtract(operation, hash, hashLen);
}

__utee_fortify_storage
inline __utee_fortify_attrs TEE_Result
TEE_CipherUpdate(TEE_OperationHandle operation,
		 const void *srcData,
		 __utee_fortify_size_t srcLen,
		 void * const destData __utee_pos0,
		 __utee_fortify_size_t *destLen)
{
	if (destLen)
		__utee_check_bytes(destData, *destLen);
	return __utee_fortify_real_TEE_CipherUpdate(operation,
						    srcData,
						    srcLen,
						    destData,
						    destLen);
}

__utee_fortify_storage
inline __utee_fortify_attrs TEE_Result
TEE_CipherDoFinal(TEE_OperationHandle operation,
		  const void *srcData,
		  __utee_fortify_size_t srcLen,
		  void * const destData __utee_pos0,
		  __utee_fortify_size_t *destLen)
{
	if (destLen)
		__utee_check_bytes(destData, *destLen);
	return __utee_fortify_real_TEE_CipherDoFinal(operation,
						     srcData,
						     srcLen,
						     destData,
						     destLen);
}

__utee_fortify_storage
inline __utee_fortify_attrs TEE_Result
TEE_MACComputeFinal(TEE_OperationHandle operation,
		    const void *message,
		    __utee_fortify_size_t messageLen,
		    void * const mac __utee_pos0,
		    __utee_fortify_size_t *macLen)
{
	if (macLen)
		__utee_check_bytes(mac, *macLen);
	return __utee_fortify_real_TEE_MACComputeFinal(operation,
						       message,
						       messageLen,
						       mac,
						       macLen);
}

__utee_fortify_storage
inline __utee_fortify_attrs TEE_Result
TEE_AEUpdate(TEE_OperationHandle operation,
	     const void *srcData,
	     __utee_fortify_size_t srcLen,
	     void * const destData __utee_pos0,
	     __utee_fortify_size_t *destLen)
{
	if (destLen)
		__utee_check_bytes(destData, *destLen);
	return __utee_fortify_real_TEE_AEUpdate(operation,
						srcData,
						srcLen,
						destData,
						destLen);
}

__utee_fortify_storage
inline __utee_fortify_attrs TEE_Result
TEE_AEEncryptFinal(TEE_OperationHandle operation,
		   const void *srcData,
		   __utee_fortify_size_t srcLen,
		   void * const destData __utee_pos0,
		   __utee_fortify_size_t *destLen,
		   void * const tag __utee_pos0,
		   __utee_fortify_size_t *tagLen)
{
	if (destLen)
		__utee_check_bytes(destData, *destLen);
	if (tagLen)
		__utee_check_bytes(tag, *tagLen);
	return __utee_fortify_real_TEE_AEEncryptFinal(operation,
						      srcData,
						      srcLen,
						      destData,
						      destLen,
						      tag,
						      tagLen);
}

__utee_fortify_storage
inline __utee_fortify_attrs TEE_Result
TEE_AEDecryptFinal(TEE_OperationHandle operation,
		   const void *srcData,
		   __utee_fortify_size_t srcLen,
		   void * const destData __utee_pos0,
		   __utee_fortify_size_t *destLen,
		   void *tag,
		   __utee_fortify_size_t tagLen)
{
	if (destLen)
		__utee_check_bytes(destData, *destLen);
	return __utee_fortify_real_TEE_AEDecryptFinal(operation,
						      srcData,
						      srcLen,
						      destData,
						      destLen,
						      tag,
						      tagLen);
}

__utee_fortify_storage
inline __utee_fortify_attrs TEE_Result
TEE_AsymmetricEncrypt(TEE_OperationHandle operation,
		      const TEE_Attribute *params,
		      uint32_t paramCount,
		      const void *srcData,
		      __utee_fortify_size_t srcLen,
		      void * const destData __utee_pos0,
		      __utee_fortify_size_t *destLen)
{
	if (destLen)
		__utee_check_bytes(destData, *destLen);
	return __utee_fortify_real_TEE_AsymmetricEncrypt(operation,
							 params,
							 paramCount,
							 srcData,
							 srcLen,
							 destData,
							 destLen);
}

__utee_fortify_storage
inline __utee_fortify_attrs TEE_Result
TEE_AsymmetricDecrypt(TEE_OperationHandle operation,
		      const TEE_Attribute *params,
		      uint32_t paramCount,
		      const void *srcData,
		      __utee_fortify_size_t srcLen,
		      void * const destData __utee_pos0,
		      __utee_fortify_size_t *destLen)
{
	if (destLen)
		__utee_check_bytes(destData, *destLen);
	return __utee_fortify_real_TEE_AsymmetricDecrypt(operation,
							 params,
							 paramCount,
							 srcData,
							 srcLen,
							 destData,
							 destLen);
}

__utee_fortify_storage
inline __utee_fortify_attrs TEE_Result
TEE_AsymmetricSignDigest(TEE_OperationHandle operation,
			 const TEE_Attribute *params,
			 uint32_t paramCount,
			 const void *digest,
			 __utee_fortify_size_t digestLen,
			 void * const signature __utee_pos0,
			 __utee_fortify_size_t *signatureLen)
{
	if (signatureLen)
		__utee_check_bytes(signature, *signatureLen);
	return __utee_fortify_real_TEE_AsymmetricSignDigest(operation,
							    params,
							    paramCount,
							    digest,
							    digestLen,
							    signature,
							    signatureLen);
}

__utee_fortify_storage
inline __utee_fortify_attrs TEE_Result
TEE_BigIntConvertToOctetString(uint8_t * const buffer __utee_pos0,
			       __utee_fortify_size_t *bufferLen,
			       const TEE_BigInt *bigInt)
{
	if (bufferLen)
		__utee_check_bytes(buffer, *bufferLen);
	return __utee_fortify_real_TEE_BigIntConvertToOctetString(buffer,
								  bufferLen,
								  bigInt);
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
