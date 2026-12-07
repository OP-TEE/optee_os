/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __SECBOOT_PRIV_H
#define __SECBOOT_PRIV_H

#include <stdbool.h>
#include <tee_api_types.h>

/* Is image anti-rollback enabled by the PIL anti-rollback enable fuse? */
TEE_Result secboot_image_arb_enabled(bool *enabled);

#endif /* __SECBOOT_PRIV_H */
