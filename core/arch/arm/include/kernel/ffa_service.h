/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __KERNEL_FFA_SERVICE_H
#define __KERNEL_FFA_SERVICE_H

#include <kernel/thread.h>
#include <scattered_array.h>
#include <tee_api_types.h>

#define FFA_DIRECT_MSG_WORDS	14

/* UUID words use the FF-A byte encoding, as in partition manifests. */
struct ffa_service {
	uint32_t uuid[4];
	/*
	 * Calls may run concurrently on per-CPU temporary stacks without
	 * a current thread. Keep stack use small and use only resident
	 * code and data. Do not block, issue RPCs or use per-thread state.
	 * Overwrite @data with the reply and clear unused words.
	 */
	void (*direct_req)(uint16_t source,
			   uint64_t data[FFA_DIRECT_MSG_WORDS]);
};

#define ffa_service_register(...)	\
	SCATTERED_ARRAY_DEFINE_ITEM(ffa_services, struct ffa_service) = \
		{ __VA_ARGS__ }

struct ffa_service_partition {
	uint16_t id;
	uint16_t execution_context;
	uint32_t properties;
};

TEE_Result ffa_service_discover(const uint32_t uuid[4],
				struct ffa_service_partition *partitions,
				size_t *count);

/* Set @resume_target to zero for a new request and preserve it on retry. */
TEE_Result ffa_service_call(uint16_t destination, const uint32_t uuid[4],
			    struct thread_smc_1_2_regs *args,
			    uint32_t *resume_target);

/* Dispatch a SEND_DIRECT_REQ2 request on the temporary stack. */
void ffa_service_handle_request(struct thread_smc_1_2_regs *args);

#endif /* __KERNEL_FFA_SERVICE_H */
