/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026, Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef _MODEM_H_
#define _MODEM_H_

#include "pas_subsys.h"

/*
 * RST_EVB lives at offset 0x10 into the MSS QDSP6SS PUB register block,
 * which starts at MSS_BASE. EVB is bits [27:4], i.e. the entry address >> 4.
 */
#define MSS_QDSP6SS_RST_EVB		0x10

extern const struct qcom_pas_ops modem_ops;

#endif /* _MODEM_H_ */
