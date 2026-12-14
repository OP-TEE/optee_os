/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __KERNEL_FFA_NOTIF_H
#define __KERNEL_FFA_NOTIF_H

#include <tee_api_types.h>

typedef void (*ffa_notif_cb)(uint16_t sender, unsigned int bit, void *data);

TEE_Result ffa_notif_bind(uint16_t sender, unsigned int bit,
			  ffa_notif_cb callback, void *data);
/* The caller must synchronize callback completion and binding reuse. */
TEE_Result ffa_notif_unbind(uint16_t sender, unsigned int bit);
TEE_Result ffa_notif_send(uint16_t receiver, unsigned int bit);

/* Retrieve pending SP notifications and run callbacks in a yielding call. */
TEE_Result ffa_notif_dispatch(void);

#endif /* __KERNEL_FFA_NOTIF_H */
