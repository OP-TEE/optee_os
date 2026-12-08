// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <string.h>
#include <string_ext.h>

void memzero_dc(void *s, size_t count)
{
	memset(s, 0, count);
}
