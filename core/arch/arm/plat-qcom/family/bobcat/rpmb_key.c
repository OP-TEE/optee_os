// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <config.h>
#include <stdbool.h>
#include <tee/tee_fs.h>

/*
 * The RPMB key is derived from the HUK and can only be programmed once.
 * Without the TME-Lite HUK the key would be derived from the dummy HUK, which
 * makes it worthless and impossible to replace.
 */
bool plat_rpmb_key_is_ready(void)
{
	return IS_ENABLED(CFG_QCOM_TMEL_HUK);
}
