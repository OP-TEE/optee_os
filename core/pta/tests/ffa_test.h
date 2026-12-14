/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __PTA_TESTS_FFA_TEST_H
#define __PTA_TESTS_FFA_TEST_H

#include <tee_api_types.h>

#define FFA_TEST_MEMORY_TAG	UINT64_C(0x4f505445454d454d)
#define FFA_TEST_NOTIF_TAG	UINT64_C(0x4f505445454e5446)

struct ffa_test_peer {
	uint16_t id;
	uint32_t resume_target;
	uint64_t tag;
};

TEE_Result ffa_test_call(struct ffa_test_peer *peer, uint64_t arg0,
			 uint64_t arg1);

TEE_Result ffa_test_memory(struct ffa_test_peer *peer);
TEE_Result ffa_test_receive_memory(uint16_t source, uint64_t handle,
				   uint64_t count);

TEE_Result ffa_test_notifications(struct ffa_test_peer *peer);
TEE_Result ffa_test_send_notifications(uint16_t receiver, uint64_t bit);

#endif /* __PTA_TESTS_FFA_TEST_H */
