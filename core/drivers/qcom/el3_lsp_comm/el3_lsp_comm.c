// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 *
 * Communication with the logical partition (LSP) of the TF-A EL3 SPMC.
 *
 * OP-TEE is an FF-A SP of the EL3 SPMC. It sends FF-A direct
 * messages to the TF-A QCOM TEE LSP using FFA_MSG_SEND_DIRECT_REQ2
 * and gets a FFA_MSG_SEND_DIRECT_RESP2 back. Buffers go through
 * one page of secure memory shared with the LSP.
 */

#include <compiler.h>
#include <drivers/qcom/el3_lsp_comm/el3_lsp_comm.h>
#include <ffa.h>
#include <initcall.h>
#include <inttypes.h>
#include <io.h>
#include <kernel/dt.h>
#include <kernel/mutex.h>
#include <kernel/thread.h>
#include <kernel/thread_spmc.h>
#include <libfdt.h>
#include <mm/core_mmu.h>
#include <stdint.h>
#include <string.h>
#include <tee/uuid.h>
#include <tee_api_types.h>
#include <trace.h>
#include <types_ext.h>
#include <util.h>

/* Description of the memory region of the SP manifest of the shared page */
#define EL3_LSP_COMM_SHMEM_DESC	"qcom,ffa-shmem"

/* Property of the SP manifest with the FF-A UUID of the QCOM TEE LSP */
#define EL3_LSP_COMM_LSP_UUID_PROP	"qcom,tee-lsp-uuid"

/* Index in the SMC registers of the first argument and result register */
#define EL3_LSP_COMM_FIRST_REG		6

/* The FF-A ID of the LSP, from the SPMC */
static uint16_t lsp_id;

/* The shared memory: its lock, its mapping and its size */
static struct mutex shmem_mutex;
static void *shmem_va;
static size_t shmem_size;

/*
 * Pack the UUID of a service in x2 and x3: the 16 bytes of the UUID, in the
 * order of its text form, are read as two little-endian 64-bit numbers.
 */
static void uuid_to_regs(const TEE_UUID *uuid, uint64_t *x2, uint64_t *x3)
{
	uint8_t octets[sizeof(TEE_UUID)] = { };

	tee_uuid_to_octets(octets, uuid);
	*x2 = get_le64(octets);
	*x3 = get_le64(octets + sizeof(uint64_t));
}

static TEE_Result lsp_status_to_res(uint64_t status)
{
	switch (status) {
	case EL3_LSP_COMM_LSP_ST_SUCCESS:
		return TEE_SUCCESS;
	case EL3_LSP_COMM_LSP_ST_FAILURE:
		return TEE_ERROR_GENERIC;
	case EL3_LSP_COMM_LSP_ST_INVALID_PARAM:
		return TEE_ERROR_BAD_PARAMETERS;
	case EL3_LSP_COMM_LSP_ST_NOT_SUPPORTED:
		return TEE_ERROR_NOT_SUPPORTED;
	case EL3_LSP_COMM_LSP_ST_DENIED:
		return TEE_ERROR_ACCESS_DENIED;
	default:
		EMSG("EL3_LSP_COMM: unknown LSP status %#"PRIx64, status);
		return TEE_ERROR_COMMUNICATION;
	}
}

static TEE_Result ffa_error_to_res(int32_t error)
{
	switch (error) {
	case FFA_NOT_SUPPORTED:
		return TEE_ERROR_NOT_SUPPORTED;
	case FFA_INVALID_PARAMETERS:
		return TEE_ERROR_BAD_PARAMETERS;
	case FFA_DENIED:
		return TEE_ERROR_ACCESS_DENIED;
	case FFA_BUSY:
	case FFA_RETRY:
		return TEE_ERROR_BUSY;
	default:
		return TEE_ERROR_COMMUNICATION;
	}
}

/*
 * Copy the response of the LSP from the shared page to the output buffer of the
 * caller. @len is the size of the response that the LSP reports in x5.
 */
static TEE_Result copy_response(uint64_t len, struct el3_lsp_msg *msg)
{
	if (len > shmem_size) {
		EMSG("EL3_LSP_COMM: response %"PRIu64", shmem %zu bytes",
		     len, shmem_size);
		return TEE_ERROR_COMMUNICATION;
	}

	if (len > msg->out_size) {
		msg->out_size = len;
		return TEE_ERROR_SHORT_BUFFER;
	}

	if (len)
		memcpy(msg->out_buf, shmem_va, len);
	msg->out_size = len;

	return TEE_SUCCESS;
}

/*
 * Interface to communicate with the QCOM TEE LSP in TF-A.
 *
 *   FFA_MSG_SEND_DIRECT_REQ2 (OP-TEE -> LSP)
 *     w1 = (OP-TEE FF-A ID << 16) | FF-A ID of the LSP
 *     x2, x3 = UUID of the service
 *     x4 = 0
 *     x5 = size of the input buffer in the shared page, 0 if there is none
 *     x6..x17 = arguments, defined by the service
 *
 *   FFA_MSG_SEND_DIRECT_RESP2 (LSP -> OP-TEE)
 *     w1 = (FF-A ID of the LSP << 16) | OP-TEE FF-A ID
 *     x2 = x3 = 0
 *     x4 = status of the LSP (EL3_LSP_COMM_LSP_ST_*)
 *     x5 = size of the output buffer that the LSP wrote to the shared page,
 *          0 if it wrote nothing
 *     x6..x17 = results, defined by the service
 *
 */
TEE_Result el3_lsp_send(struct el3_lsp_msg *msg)
{
	struct thread_smc_1_2_regs args = { };
	TEE_Result res = TEE_SUCCESS;
	uint16_t optee_id = 0;
	size_t i = 0;

	if (!shmem_va) {
		EMSG("EL3_LSP_COMM: not initialized");
		return TEE_ERROR_BAD_STATE;
	}

	/* Validate the buffers */
	if (!msg || !msg->service_uuid || (msg->in_size && !msg->in_buf) ||
	    (msg->out_size && !msg->out_buf))
		return TEE_ERROR_BAD_PARAMETERS;

	if (msg->in_size > shmem_size) {
		EMSG("EL3_LSP_COMM: input %zu bytes, shared memory %zu bytes",
		     msg->in_size, shmem_size);
		return TEE_ERROR_EXCESS_DATA;
	}

	mutex_lock(&shmem_mutex);

	if (msg->in_size)
		memcpy(shmem_va, msg->in_buf, msg->in_size);

	/* Populate the registers, x4 is 0 and x5 is the size of the input */
	optee_id = spmc_get_optee_ffa_id();
	args.a0 = FFA_MSG_SEND_DIRECT_REQ2;
	args.a1 = SHIFT_U32(optee_id, 16) | lsp_id;
	uuid_to_regs(msg->service_uuid, &args.a2, &args.a3);
	args.a4 = 0;
	args.a5 = msg->in_size;
	for (i = 0; i < EL3_LSP_COMM_NUM_REGS; i++)
		args.a[EL3_LSP_COMM_FIRST_REG + i] = msg->regs[i];

	thread_smccc_1_2(&args);

	if (args.a0 == FFA_MSG_SEND_DIRECT_RESP2 &&
	    FFA_SRC(args.a1) == lsp_id &&
	    FFA_DST(args.a1) == optee_id) {
		for (i = 0; i < EL3_LSP_COMM_NUM_REGS; i++)
			msg->regs[i] = args.a[EL3_LSP_COMM_FIRST_REG + i];

		res = lsp_status_to_res(args.a4);
		if (res == TEE_SUCCESS)
			res = copy_response(args.a5, msg);
	} else if (args.a0 == FFA_ERROR) {
		res = ffa_error_to_res((int32_t)args.a2);
		EMSG("EL3_LSP_COMM: FFA_ERROR %"PRId32, (int32_t)args.a2);
	} else {
		EMSG("EL3_LSP_COMM: unexpected response %#"PRIx64" %#"PRIx64,
		     args.a0, args.a1);
		res = TEE_ERROR_COMMUNICATION;
	}

	mutex_unlock(&shmem_mutex);

	return res;
}

/*
 * Get the UUID of the LSP from the root node of the SP manifest @fdt, as the
 * four 32-bit words of the UUID of the LSP in TF-A:
 *
 * qcom,tee-lsp-uuid = <w0 w1 w2 w3>;
 */
static TEE_Result get_lsp_uuid(const void *fdt, uint32_t uuid[4])
{
	const fdt32_t *p = NULL;
	int len = 0;
	int i = 0;

	p = fdt_getprop(fdt, 0, EL3_LSP_COMM_LSP_UUID_PROP, &len);
	if (!p)
		return TEE_ERROR_ITEM_NOT_FOUND;
	if (len != 4 * (int)sizeof(*p))
		return TEE_ERROR_BAD_FORMAT;

	for (i = 0; i < 4; i++)
		uuid[i] = fdt32_to_cpu(p[i]);

	return TEE_SUCCESS;
}

/*
 * Get the FF-A ID of the LSP from the SPMC with FFA_PARTITION_INFO_GET_REGS,
 * using the UUID of the LSP from the SP manifest @fdt:
 *
 *   FFA_PARTITION_INFO_GET_REGS (OP-TEE -> SPMC)
 *     x1 = w0 | (w1 << 32), x2 = w2 | (w3 << 32): UUID of the LSP
 *     x3 = 0: start index 0, UUID information tag 0
 *
 *   FFA_SUCCESS_64 (SPMC -> OP-TEE)
 *     x3 = FF-A ID [15:0], execution context count [31:16],
 *          partition properties [63:32] of the first partition
 */
static TEE_Result get_lsp_id(const void *fdt, uint16_t *id)
{
	struct thread_smc_1_2_regs args = { };
	TEE_Result res = TEE_SUCCESS;
	uint32_t uuid[4] = { };
	uint32_t props = 0;
	uint16_t val = 0;

	res = get_lsp_uuid(fdt, uuid);
	if (res) {
		EMSG("EL3_LSP_COMM: no valid \"%s\" in the SP manifest",
		     EL3_LSP_COMM_LSP_UUID_PROP);
		return res;
	}

	args.a0 = FFA_PARTITION_INFO_GET_REGS;
	args.a1 = reg_pair_to_64(uuid[1], uuid[0]);
	args.a2 = reg_pair_to_64(uuid[3], uuid[2]);

	thread_smccc_1_2(&args);

	if (args.a0 == FFA_ERROR) {
		EMSG("EL3_LSP_COMM: FFA_PARTITION_INFO_GET_REGS: FFA_ERROR %"
		     PRId32, (int32_t)args.a2);
		return ffa_error_to_res((int32_t)args.a2);
	}
	if (args.a0 != FFA_SUCCESS_64) {
		EMSG("EL3_LSP_COMM: FFA_PARTITION_INFO_GET_REGS: response %#"
		     PRIx64, args.a0);
		return TEE_ERROR_COMMUNICATION;
	}

	val = args.a3 & UINT16_MAX;
	props = args.a3 >> 32;

	/* The ID of an endpoint of the secure world, but not the SPMC */
	if (val < FFA_SWD_ID_MIN || spmc_is_reserved_id(val)) {
		EMSG("EL3_LSP_COMM: invalid LSP ID %#"PRIx16, val);
		return TEE_ERROR_BAD_FORMAT;
	}

	/* The LSP must take FFA_MSG_SEND_DIRECT_REQ2 */
	if (!(props & FFA_PART_PROP_DIRECT_REQ2_RECV)) {
		EMSG("EL3_LSP_COMM: LSP %#"PRIx16" properties %#"PRIx32,
		     val, props);
		return TEE_ERROR_NOT_SUPPORTED;
	}

	*id = val;

	return TEE_SUCCESS;
}

/*
 * Get the address and the size of the shared page from the memory region of
 * the SP manifest @fdt that describes it:
 *
 * memory-regions {
 *	<any name> {
 *		description = "qcom,ffa-shmem";
 *		pages-count = <number of 4 KiB pages>;
 *		base-address = <address>;
 *	};
 * };
 */
static TEE_Result get_shmem(const void *fdt, paddr_t *pa, size_t *size)
{
	const char *description = NULL;
	uint64_t base = 0;
	uint64_t pages = 0;
	int regions = 0;
	int node = 0;
	int len = 0;

	regions = fdt_subnode_offset(fdt, 0, "memory-regions");
	if (regions < 0)
		return TEE_ERROR_ITEM_NOT_FOUND;

	fdt_for_each_subnode(node, fdt, regions) {
		description = fdt_getprop(fdt, node, "description", &len);
		if (!description ||
		    len != (int)sizeof(EL3_LSP_COMM_SHMEM_DESC) ||
		    memcmp(description, EL3_LSP_COMM_SHMEM_DESC, len))
			continue;

		if (dt_getprop_as_number(fdt, node, "base-address", &base) ||
		    dt_getprop_as_number(fdt, node, "pages-count", &pages) ||
		    !base || !pages ||
		    MUL_OVERFLOW(pages, SMALL_PAGE_SIZE, size))
			return TEE_ERROR_BAD_FORMAT;

		*pa = base;

		return TEE_SUCCESS;
	}

	return TEE_ERROR_ITEM_NOT_FOUND;
}

static TEE_Result el3_lsp_comm_init(void)
{
	const void *fdt = get_manifest_dt();
	TEE_Result res = TEE_SUCCESS;
	paddr_t pa = 0;
	size_t size = 0;
	uint16_t id = 0;

	mutex_init(&shmem_mutex);

	if (!fdt) {
		EMSG("EL3_LSP_COMM: no SP manifest");
		return TEE_ERROR_ITEM_NOT_FOUND;
	}

	res = get_lsp_id(fdt, &id);
	if (res)
		return res;

	res = get_shmem(fdt, &pa, &size);
	if (res) {
		EMSG("EL3_LSP_COMM: no valid shared memory in the SP manifest");
		return res;
	}

	lsp_id = id;
	/*
	 * The LSP maps the page as Normal, Write-Back, Inner Shareable, Secure
	 * memory too, so the caches are coherent and no cache maintenance is
	 * needed around the requests.
	 */
	shmem_va = core_mmu_add_mapping(MEM_AREA_RAM_SEC, pa, size);
	if (!shmem_va) {
		EMSG("EL3_LSP_COMM: cannot map shared memory at PA %#"PRIxPA,
		     pa);
		return TEE_ERROR_GENERIC;
	}
	shmem_size = size;

	DMSG("EL3_LSP_COMM: LSP ID %#"PRIx16", shared memory PA %#"PRIxPA
	     " size %zu", lsp_id, pa, size);

	return TEE_SUCCESS;
}
service_init_late(el3_lsp_comm_init);
