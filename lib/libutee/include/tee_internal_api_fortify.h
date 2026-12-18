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

extern TEE_Result
__ta_real_TEE_GetPropertyAsString(TEE_PropSetHandle propsetOrEnumerator,
				  const char *name,
				  char *valueBuffer,
				  uint32_t *valueBufferLen)
	__asm__("__GP11_TEE_GetPropertyAsString");

extern TEE_Result
__ta_real_TEE_GetPropertyAsBinaryBlock(TEE_PropSetHandle propsetOrEnumerator,
				       const char *name,
				       void *valueBuffer,
				       uint32_t *valueBufferLen)
	__asm__("__GP11_TEE_GetPropertyAsBinaryBlock");

extern TEE_Result
__ta_real_TEE_GetPropertyName(TEE_PropSetHandle enumerator,
			      void *nameBuffer,
			      uint32_t *nameBufferLen)
	__asm__("__GP11_TEE_GetPropertyName");

extern TEE_Result
__ta_real_TEE_GetObjectBufferAttribute(TEE_ObjectHandle object,
				       uint32_t attributeID,
				       void *buffer,
				       uint32_t *size)
	__asm__("__GP11_TEE_GetObjectBufferAttribute");

extern TEE_Result
__ta_real_TEE_GetOperationInfoMultiple(TEE_OperationHandle operation,
				       TEE_OperationInfoMultiple *info,
				       uint32_t *operationSize)
	__asm__("__GP11_TEE_GetOperationInfoMultiple");

extern TEE_Result
__ta_real_TEE_DigestDoFinal(TEE_OperationHandle operation,
			    const void *chunk,
			    uint32_t chunkLen,
			    void *hash,
			    uint32_t *hashLen)
	__asm__("__GP11_TEE_DigestDoFinal");

extern TEE_Result
__ta_real_TEE_DigestExtract(TEE_OperationHandle operation,
			    void *hash,
			    size_t *hashLen)
	__asm__("TEE_DigestExtract");

extern TEE_Result
__ta_real_TEE_CipherUpdate(TEE_OperationHandle operation,
			   const void *srcData,
			   uint32_t srcLen,
			   void *destData,
			   uint32_t *destLen)
	__asm__("__GP11_TEE_CipherUpdate");

extern TEE_Result
__ta_real_TEE_CipherDoFinal(TEE_OperationHandle operation,
			    const void *srcData,
			    uint32_t srcLen,
			    void *destData,
			    uint32_t *destLen)
	__asm__("__GP11_TEE_CipherDoFinal");

extern TEE_Result
__ta_real_TEE_MACComputeFinal(TEE_OperationHandle operation,
			      const void *message,
			      uint32_t messageLen,
			      void *mac,
			      uint32_t *macLen)
	__asm__("__GP11_TEE_MACComputeFinal");

extern TEE_Result
__ta_real_TEE_AEUpdate(TEE_OperationHandle operation,
		       const void *srcData,
		       uint32_t srcLen,
		       void *destData,
		       uint32_t *destLen)
	__asm__("__GP11_TEE_AEUpdate");

extern TEE_Result
__ta_real_TEE_AEEncryptFinal(TEE_OperationHandle operation,
			     const void *srcData,
			     uint32_t srcLen,
			     void *destData,
			     uint32_t *destLen,
			     void *tag,
			     uint32_t *tagLen)
	__asm__("__GP11_TEE_AEEncryptFinal");

extern TEE_Result
__ta_real_TEE_AEDecryptFinal(TEE_OperationHandle operation,
			     const void *srcData,
			     uint32_t srcLen,
			     void *destData,
			     uint32_t *destLen,
			     void *tag,
			     uint32_t tagLen)
	__asm__("__GP11_TEE_AEDecryptFinal");

extern TEE_Result
__ta_real_TEE_AsymmetricEncrypt(TEE_OperationHandle operation,
				const __GP11_TEE_Attribute *params,
				uint32_t paramCount,
				const void *srcData,
				uint32_t srcLen,
				void *destData,
				uint32_t *destLen)
	__asm__("__GP11_TEE_AsymmetricEncrypt");

extern TEE_Result
__ta_real_TEE_AsymmetricDecrypt(TEE_OperationHandle operation,
				const __GP11_TEE_Attribute *params,
				uint32_t paramCount,
				const void *srcData,
				uint32_t srcLen,
				void *destData,
				uint32_t *destLen)
	__asm__("__GP11_TEE_AsymmetricDecrypt");

extern TEE_Result
__ta_real_TEE_AsymmetricSignDigest(TEE_OperationHandle operation,
				   const __GP11_TEE_Attribute *params,
				   uint32_t paramCount,
				   const void *digest,
				   uint32_t digestLen,
				   void *signature,
				   uint32_t *signatureLen)
	__asm__("__GP11_TEE_AsymmetricSignDigest");

extern TEE_Result
__ta_real_TEE_BigIntConvertToOctetString(uint8_t *buffer,
					 uint32_t *bufferLen,
					 const TEE_BigInt *bigInt)
	__asm__("__GP11_TEE_BigIntConvertToOctetString");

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

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
__GP11_TEE_GetPropertyAsString(TEE_PropSetHandle propsetOrEnumerator,
			       const char *name,
			       char * const valueBuffer __ta_pos0,
			       uint32_t *valueBufferLen)
{
	if (valueBufferLen)
		__ta_check_bytes(valueBuffer, *valueBufferLen);
	return __ta_real_TEE_GetPropertyAsString(propsetOrEnumerator,
						 name,
						 valueBuffer,
						 valueBufferLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
__GP11_TEE_GetPropertyAsBinaryBlock(TEE_PropSetHandle propsetOrEnumerator,
				    const char *name,
				    void * const valueBuffer __ta_pos0,
				    uint32_t *valueBufferLen)
{
	if (valueBufferLen)
		__ta_check_bytes(valueBuffer, *valueBufferLen);
	return __ta_real_TEE_GetPropertyAsBinaryBlock(propsetOrEnumerator,
						      name,
						      valueBuffer,
						      valueBufferLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
__GP11_TEE_GetPropertyName(TEE_PropSetHandle enumerator,
			   void * const nameBuffer __ta_pos0,
			   uint32_t *nameBufferLen)
{
	if (nameBufferLen)
		__ta_check_bytes(nameBuffer, *nameBufferLen);
	return __ta_real_TEE_GetPropertyName(enumerator,
					     nameBuffer,
					     nameBufferLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
__GP11_TEE_GetObjectBufferAttribute(TEE_ObjectHandle object,
				    uint32_t attributeID,
				    void * const buffer __ta_pos0,
				    uint32_t *size)
{
	if (size)
		__ta_check_bytes(buffer, *size);
	return __ta_real_TEE_GetObjectBufferAttribute(object,
						      attributeID,
						      buffer,
						      size);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
__GP11_TEE_GetOperationInfoMultiple(TEE_OperationHandle operation,
				    TEE_OperationInfoMultiple * const
				    info __ta_pos0,
				    uint32_t *operationSize)
{
	if (operationSize)
		__ta_check_bytes(info, *operationSize);
	return __ta_real_TEE_GetOperationInfoMultiple(operation,
						      info,
						      operationSize);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
__GP11_TEE_DigestDoFinal(TEE_OperationHandle operation,
			 const void *chunk,
			 uint32_t chunkLen,
			 void * const hash __ta_pos0,
			 uint32_t *hashLen)
{
	if (hashLen)
		__ta_check_bytes(hash, *hashLen);
	return __ta_real_TEE_DigestDoFinal(operation,
					   chunk,
					   chunkLen,
					   hash,
					   hashLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
TEE_DigestExtract(TEE_OperationHandle operation,
		  void * const hash __ta_pos0,
		  size_t *hashLen)
{
	if (hashLen)
		__ta_check_bytes(hash, *hashLen);
	return __ta_real_TEE_DigestExtract(operation, hash, hashLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
__GP11_TEE_CipherUpdate(TEE_OperationHandle operation,
			const void *srcData,
			uint32_t srcLen,
			void * const destData __ta_pos0,
			uint32_t *destLen)
{
	if (destLen)
		__ta_check_bytes(destData, *destLen);
	return __ta_real_TEE_CipherUpdate(operation,
					  srcData,
					  srcLen,
					  destData,
					  destLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
__GP11_TEE_CipherDoFinal(TEE_OperationHandle operation,
			 const void *srcData,
			 uint32_t srcLen,
			 void * const destData __ta_pos0,
			 uint32_t *destLen)
{
	if (destLen)
		__ta_check_bytes(destData, *destLen);
	return __ta_real_TEE_CipherDoFinal(operation,
					   srcData,
					   srcLen,
					   destData,
					   destLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
__GP11_TEE_MACComputeFinal(TEE_OperationHandle operation,
			   const void *message,
			   uint32_t messageLen,
			   void * const mac __ta_pos0,
			   uint32_t *macLen)
{
	if (macLen)
		__ta_check_bytes(mac, *macLen);
	return __ta_real_TEE_MACComputeFinal(operation,
					     message,
					     messageLen,
					     mac,
					     macLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
__GP11_TEE_AEUpdate(TEE_OperationHandle operation,
		    const void *srcData,
		    uint32_t srcLen,
		    void * const destData __ta_pos0,
		    uint32_t *destLen)
{
	if (destLen)
		__ta_check_bytes(destData, *destLen);
	return __ta_real_TEE_AEUpdate(operation,
				      srcData,
				      srcLen,
				      destData,
				      destLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
__GP11_TEE_AEEncryptFinal(TEE_OperationHandle operation,
			  const void *srcData,
			  uint32_t srcLen,
			  void * const destData __ta_pos0,
			  uint32_t *destLen,
			  void * const tag __ta_pos0,
			  uint32_t *tagLen)
{
	if (destLen)
		__ta_check_bytes(destData, *destLen);
	if (tagLen)
		__ta_check_bytes(tag, *tagLen);
	return __ta_real_TEE_AEEncryptFinal(operation,
					    srcData,
					    srcLen,
					    destData,
					    destLen,
					    tag,
					    tagLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
__GP11_TEE_AEDecryptFinal(TEE_OperationHandle operation,
			  const void *srcData,
			  uint32_t srcLen,
			  void * const destData __ta_pos0,
			  uint32_t *destLen,
			  void *tag,
			  uint32_t tagLen)
{
	if (destLen)
		__ta_check_bytes(destData, *destLen);
	return __ta_real_TEE_AEDecryptFinal(operation,
					    srcData,
					    srcLen,
					    destData,
					    destLen,
					    tag,
					    tagLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
__GP11_TEE_AsymmetricEncrypt(TEE_OperationHandle operation,
			     const __GP11_TEE_Attribute *params,
			     uint32_t paramCount,
			     const void *srcData,
			     uint32_t srcLen,
			     void * const destData __ta_pos0,
			     uint32_t *destLen)
{
	if (destLen)
		__ta_check_bytes(destData, *destLen);
	return __ta_real_TEE_AsymmetricEncrypt(operation,
					       params,
					       paramCount,
					       srcData,
					       srcLen,
					       destData,
					       destLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
__GP11_TEE_AsymmetricDecrypt(TEE_OperationHandle operation,
			     const __GP11_TEE_Attribute *params,
			     uint32_t paramCount,
			     const void *srcData,
			     uint32_t srcLen,
			     void * const destData __ta_pos0,
			     uint32_t *destLen)
{
	if (destLen)
		__ta_check_bytes(destData, *destLen);
	return __ta_real_TEE_AsymmetricDecrypt(operation,
					       params,
					       paramCount,
					       srcData,
					       srcLen,
					       destData,
					       destLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
__GP11_TEE_AsymmetricSignDigest(TEE_OperationHandle operation,
				const __GP11_TEE_Attribute *params,
				uint32_t paramCount,
				const void *digest,
				uint32_t digestLen,
				void * const signature __ta_pos0,
				uint32_t *signatureLen)
{
	if (signatureLen)
		__ta_check_bytes(signature, *signatureLen);
	return __ta_real_TEE_AsymmetricSignDigest(operation,
						  params,
						  paramCount,
						  digest,
						  digestLen,
						  signature,
						  signatureLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
__GP11_TEE_BigIntConvertToOctetString(uint8_t * const buffer __ta_pos0,
				      uint32_t *bufferLen,
				      const TEE_BigInt *bigInt)
{
	if (bufferLen)
		__ta_check_bytes(buffer, *bufferLen);
	return __ta_real_TEE_BigIntConvertToOctetString(buffer,
							bufferLen,
							bigInt);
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

extern TEE_Result
__ta_real_TEE_GetPropertyAsString(TEE_PropSetHandle propsetOrEnumerator,
				  const char *name,
				  char *valueBuffer,
				  size_t *valueBufferLen)
	__asm__("TEE_GetPropertyAsString");

extern TEE_Result
__ta_real_TEE_GetPropertyAsBinaryBlock(TEE_PropSetHandle propsetOrEnumerator,
				       const char *name,
				       void *valueBuffer,
				       size_t *valueBufferLen)
	__asm__("TEE_GetPropertyAsBinaryBlock");

extern TEE_Result
__ta_real_TEE_GetPropertyName(TEE_PropSetHandle enumerator,
			      void *nameBuffer,
			      size_t *nameBufferLen)
	__asm__("TEE_GetPropertyName");

extern TEE_Result
__ta_real_TEE_GetObjectBufferAttribute(TEE_ObjectHandle object,
				       uint32_t attributeID,
				       void *buffer,
				       size_t *size)
	__asm__("TEE_GetObjectBufferAttribute");

extern TEE_Result
__ta_real_TEE_GetOperationInfoMultiple(TEE_OperationHandle operation,
				       TEE_OperationInfoMultiple
				       *operationInfoMultiple,
				       size_t *operationSize)
	__asm__("TEE_GetOperationInfoMultiple");

extern TEE_Result
__ta_real_TEE_DigestDoFinal(TEE_OperationHandle operation,
			    const void *chunk,
			    size_t chunkLen,
			    void *hash,
			    size_t *hashLen)
	__asm__("TEE_DigestDoFinal");

extern TEE_Result
__ta_real_TEE_DigestExtract(TEE_OperationHandle operation,
			    void *hash,
			    size_t *hashLen)
	__asm__("TEE_DigestExtract");

extern TEE_Result
__ta_real_TEE_CipherUpdate(TEE_OperationHandle operation,
			   const void *srcData,
			   size_t srcLen,
			   void *destData,
			   size_t *destLen)
	__asm__("TEE_CipherUpdate");

extern TEE_Result
__ta_real_TEE_CipherDoFinal(TEE_OperationHandle operation,
			    const void *srcData,
			    size_t srcLen,
			    void *destData,
			    size_t *destLen)
	__asm__("TEE_CipherDoFinal");

extern TEE_Result
__ta_real_TEE_MACComputeFinal(TEE_OperationHandle operation,
			      const void *message,
			      size_t messageLen,
			      void *mac,
			      size_t *macLen)
	__asm__("TEE_MACComputeFinal");

extern TEE_Result
__ta_real_TEE_AEUpdate(TEE_OperationHandle operation,
		       const void *srcData,
		       size_t srcLen,
		       void *destData,
		       size_t *destLen)
	__asm__("TEE_AEUpdate");

extern TEE_Result
__ta_real_TEE_AEEncryptFinal(TEE_OperationHandle operation,
			     const void *srcData,
			     size_t srcLen,
			     void *destData,
			     size_t *destLen,
			     void *tag,
			     size_t *tagLen)
	__asm__("TEE_AEEncryptFinal");

extern TEE_Result
__ta_real_TEE_AEDecryptFinal(TEE_OperationHandle operation,
			     const void *srcData,
			     size_t srcLen,
			     void *destData,
			     size_t *destLen,
			     void *tag,
			     size_t tagLen)
	__asm__("TEE_AEDecryptFinal");

extern TEE_Result
__ta_real_TEE_AsymmetricEncrypt(TEE_OperationHandle operation,
				const TEE_Attribute *params,
				uint32_t paramCount,
				const void *srcData,
				size_t srcLen,
				void *destData,
				size_t *destLen)
	__asm__("TEE_AsymmetricEncrypt");

extern TEE_Result
__ta_real_TEE_AsymmetricDecrypt(TEE_OperationHandle operation,
				const TEE_Attribute *params,
				uint32_t paramCount,
				const void *srcData,
				size_t srcLen,
				void *destData,
				size_t *destLen)
	__asm__("TEE_AsymmetricDecrypt");

extern TEE_Result
__ta_real_TEE_AsymmetricSignDigest(TEE_OperationHandle operation,
				   const TEE_Attribute *params,
				   uint32_t paramCount,
				   const void *digest,
				   size_t digestLen,
				   void *signature,
				   size_t *signatureLen)
	__asm__("TEE_AsymmetricSignDigest");

extern TEE_Result
__ta_real_TEE_BigIntConvertToOctetString(uint8_t *buffer,
					 size_t *bufferLen,
					 const TEE_BigInt *bigInt)
	__asm__("TEE_BigIntConvertToOctetString");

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

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
TEE_GetPropertyAsString(TEE_PropSetHandle propsetOrEnumerator,
			const char *name,
			char * const valueBuffer __ta_pos0,
			size_t *valueBufferLen)
{
	if (valueBufferLen)
		__ta_check_bytes(valueBuffer, *valueBufferLen);
	return __ta_real_TEE_GetPropertyAsString(propsetOrEnumerator,
						 name,
						 valueBuffer,
						 valueBufferLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
TEE_GetPropertyAsBinaryBlock(TEE_PropSetHandle propsetOrEnumerator,
			     const char *name,
			     void * const valueBuffer __ta_pos0,
			     size_t *valueBufferLen)
{
	if (valueBufferLen)
		__ta_check_bytes(valueBuffer, *valueBufferLen);
	return __ta_real_TEE_GetPropertyAsBinaryBlock(propsetOrEnumerator,
						      name,
						      valueBuffer,
						      valueBufferLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
TEE_GetPropertyName(TEE_PropSetHandle enumerator,
		    void * const nameBuffer __ta_pos0,
		    size_t *nameBufferLen)
{
	if (nameBufferLen)
		__ta_check_bytes(nameBuffer, *nameBufferLen);
	return __ta_real_TEE_GetPropertyName(enumerator,
					     nameBuffer,
					     nameBufferLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
TEE_GetObjectBufferAttribute(TEE_ObjectHandle object,
			     uint32_t attributeID,
			     void * const buffer __ta_pos0,
			     size_t *size)
{
	if (size)
		__ta_check_bytes(buffer, *size);
	return __ta_real_TEE_GetObjectBufferAttribute(object,
						      attributeID,
						      buffer,
						      size);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
TEE_GetOperationInfoMultiple(TEE_OperationHandle operation,
			     TEE_OperationInfoMultiple * const
			     operationInfoMultiple __ta_pos0,
			     size_t *operationSize)
{
	if (operationSize)
		__ta_check_bytes(operationInfoMultiple, *operationSize);
	return __ta_real_TEE_GetOperationInfoMultiple(operation,
						      operationInfoMultiple,
						      operationSize);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
TEE_DigestDoFinal(TEE_OperationHandle operation,
		  const void *chunk,
		  size_t chunkLen,
		  void * const hash __ta_pos0,
		  size_t *hashLen)
{
	if (hashLen)
		__ta_check_bytes(hash, *hashLen);
	return __ta_real_TEE_DigestDoFinal(operation,
					   chunk,
					   chunkLen,
					   hash,
					   hashLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
TEE_DigestExtract(TEE_OperationHandle operation,
		  void * const hash __ta_pos0,
		  size_t *hashLen)
{
	if (hashLen)
		__ta_check_bytes(hash, *hashLen);
	return __ta_real_TEE_DigestExtract(operation, hash, hashLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
TEE_CipherUpdate(TEE_OperationHandle operation,
		 const void *srcData,
		 size_t srcLen,
		 void * const destData __ta_pos0,
		 size_t *destLen)
{
	if (destLen)
		__ta_check_bytes(destData, *destLen);
	return __ta_real_TEE_CipherUpdate(operation,
					  srcData,
					  srcLen,
					  destData,
					  destLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
TEE_CipherDoFinal(TEE_OperationHandle operation,
		  const void *srcData,
		  size_t srcLen,
		  void * const destData __ta_pos0,
		  size_t *destLen)
{
	if (destLen)
		__ta_check_bytes(destData, *destLen);
	return __ta_real_TEE_CipherDoFinal(operation,
					   srcData,
					   srcLen,
					   destData,
					   destLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
TEE_MACComputeFinal(TEE_OperationHandle operation,
		    const void *message,
		    size_t messageLen,
		    void * const mac __ta_pos0,
		    size_t *macLen)
{
	if (macLen)
		__ta_check_bytes(mac, *macLen);
	return __ta_real_TEE_MACComputeFinal(operation,
					     message,
					     messageLen,
					     mac,
					     macLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
TEE_AEUpdate(TEE_OperationHandle operation,
	     const void *srcData,
	     size_t srcLen,
	     void * const destData __ta_pos0,
	     size_t *destLen)
{
	if (destLen)
		__ta_check_bytes(destData, *destLen);
	return __ta_real_TEE_AEUpdate(operation,
				      srcData,
				      srcLen,
				      destData,
				      destLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
TEE_AEEncryptFinal(TEE_OperationHandle operation,
		   const void *srcData,
		   size_t srcLen,
		   void * const destData __ta_pos0,
		   size_t *destLen,
		   void * const tag __ta_pos0,
		   size_t *tagLen)
{
	if (destLen)
		__ta_check_bytes(destData, *destLen);
	if (tagLen)
		__ta_check_bytes(tag, *tagLen);
	return __ta_real_TEE_AEEncryptFinal(operation,
					    srcData,
					    srcLen,
					    destData,
					    destLen,
					    tag,
					    tagLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
TEE_AEDecryptFinal(TEE_OperationHandle operation,
		   const void *srcData,
		   size_t srcLen,
		   void * const destData __ta_pos0,
		   size_t *destLen,
		   void *tag,
		   size_t tagLen)
{
	if (destLen)
		__ta_check_bytes(destData, *destLen);
	return __ta_real_TEE_AEDecryptFinal(operation,
					    srcData,
					    srcLen,
					    destData,
					    destLen,
					    tag,
					    tagLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
TEE_AsymmetricEncrypt(TEE_OperationHandle operation,
		      const TEE_Attribute *params,
		      uint32_t paramCount,
		      const void *srcData,
		      size_t srcLen,
		      void * const destData __ta_pos0,
		      size_t *destLen)
{
	if (destLen)
		__ta_check_bytes(destData, *destLen);
	return __ta_real_TEE_AsymmetricEncrypt(operation,
					       params,
					       paramCount,
					       srcData,
					       srcLen,
					       destData,
					       destLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
TEE_AsymmetricDecrypt(TEE_OperationHandle operation,
		      const TEE_Attribute *params,
		      uint32_t paramCount,
		      const void *srcData,
		      size_t srcLen,
		      void * const destData __ta_pos0,
		      size_t *destLen)
{
	if (destLen)
		__ta_check_bytes(destData, *destLen);
	return __ta_real_TEE_AsymmetricDecrypt(operation,
					       params,
					       paramCount,
					       srcData,
					       srcLen,
					       destData,
					       destLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
TEE_AsymmetricSignDigest(TEE_OperationHandle operation,
			 const TEE_Attribute *params,
			 uint32_t paramCount,
			 const void *digest,
			 size_t digestLen,
			 void * const signature __ta_pos0,
			 size_t *signatureLen)
{
	if (signatureLen)
		__ta_check_bytes(signature, *signatureLen);
	return __ta_real_TEE_AsymmetricSignDigest(operation,
						  params,
						  paramCount,
						  digest,
						  digestLen,
						  signature,
						  signatureLen);
}

__ta_fortify_storage inline __ta_fortify_attrs TEE_Result
TEE_BigIntConvertToOctetString(uint8_t * const buffer __ta_pos0,
			       size_t *bufferLen,
			       const TEE_BigInt *bigInt)
{
	if (bufferLen)
		__ta_check_bytes(buffer, *bufferLen);
	return __ta_real_TEE_BigIntConvertToOctetString(buffer,
							bufferLen,
							bigInt);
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
