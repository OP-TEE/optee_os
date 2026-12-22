// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Deadband Inc.
 */

/*
 * Trusted applications control one indicator at a time. While active,
 * normal world cannot change it.
 *
 * DT node compatible with "optee,user-indicator"
 * - pinctrl-names, pinctrl-0, pinctrl-1 pin states "active" and "idle".
 *   "active" drives the indicator. "idle" returns pins to their normal
 *   world alternate function. "idle" applies at probe and on
 *   deactivation. Neither state sets the non-secure pin flag. Both apply
 *   while pins are secure.
 * - access-controllers, access-controllers-names firewall configurations
 *   named "active" and "idle", one per controller. Several may share a
 *   name across GPIO banks. "active" secures pins and applies before
 *   "active" pin state. "idle" applies after "idle" pin state.
 */

#include <drivers/firewall_device.h>
#include <drivers/pinctrl.h>
#include <kernel/dt.h>
#include <kernel/dt_driver.h>
#include <kernel/mutex.h>
#include <kernel/pseudo_ta.h>
#include <kernel/ts_manager.h>
#include <kernel/user_ta.h>
#include <libfdt.h>
#include <malloc.h>
#include <pta_user_indicator.h>
#include <string.h>
#include <tee_api_defines.h>
#include <trace.h>

#define PTA_NAME "user_indicator.pta"

/* Firewall entries per state */
#define FW_MAX 4

/*
 * struct user_indicator - Indicator pins and their owner
 * @pin_active: Pin state while active
 * @pin_idle: Pin state while idle
 * @fw_active: Firewall configurations while active, NULL terminated
 * @fw_idle: Firewall configurations while idle, NULL terminated
 * @owner: Session controlling the active indicator, or NULL
 */
struct user_indicator {
	struct pinctrl_state *pin_active;
	struct pinctrl_state *pin_idle;
	struct firewall_query *fw_active[FW_MAX + 1];
	struct firewall_query *fw_idle[FW_MAX + 1];
	void *owner;
};

static struct user_indicator *indicator;
static struct mutex indicator_mu = MUTEX_INITIALIZER;

static TEE_Result set_firewall(struct firewall_query **fw)
{
	TEE_Result res = TEE_SUCCESS;

	for (; *fw; fw++) {
		res = firewall_set_configuration(*fw);
		if (res) {
			EMSG("Firewall configuration failed: %#"PRIx32, res);
			return res;
		}
	}

	return TEE_SUCCESS;
}

/* Caller must hold indicator_mu */
static TEE_Result set_idle(struct user_indicator *ind)
{
	TEE_Result res = TEE_ERROR_GENERIC;

	/* Pin states apply to secure pins only */
	res = set_firewall(ind->fw_active);
	if (res)
		return res;

	res = pinctrl_apply_state(ind->pin_idle);
	if (res) {
		EMSG("Idle pin state failed: %#"PRIx32, res);
		return res;
	}

	res = set_firewall(ind->fw_idle);
	if (res)
		return res;

	ind->owner = NULL;

	return TEE_SUCCESS;
}

static TEE_Result cmd_activate(void *sess, uint32_t ptypes)
{
	TEE_Result res = TEE_ERROR_GENERIC;

	if (ptypes != TEE_PARAM_TYPES(TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE))
		return TEE_ERROR_BAD_PARAMETERS;

	mutex_lock(&indicator_mu);

	if (indicator->owner) {
		res = indicator->owner == sess ? TEE_SUCCESS : TEE_ERROR_BUSY;
		goto out;
	}

	/* Secure pins first, normal world cannot override state */
	res = set_firewall(indicator->fw_active);
	if (res) {
		set_idle(indicator);
		goto out;
	}

	res = pinctrl_apply_state(indicator->pin_active);
	if (res) {
		set_idle(indicator);
		goto out;
	}

	indicator->owner = sess;
out:
	mutex_unlock(&indicator_mu);

	return res;
}

static TEE_Result cmd_deactivate(void *sess, uint32_t ptypes)
{
	TEE_Result res = TEE_SUCCESS;

	if (ptypes != TEE_PARAM_TYPES(TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE))
		return TEE_ERROR_BAD_PARAMETERS;

	mutex_lock(&indicator_mu);
	if (indicator->owner == sess)
		res = set_idle(indicator);
	mutex_unlock(&indicator_mu);

	return res;
}

static TEE_Result open_session(uint32_t ptypes __unused,
			       TEE_Param params[TEE_NUM_PARAMS] __unused,
			       void **sess_ctx)
{
	struct ts_session *caller = ts_get_calling_session();

	if (!caller || !is_user_ta_ctx(caller->ctx))
		return TEE_ERROR_ACCESS_DENIED;

	if (!indicator)
		return TEE_ERROR_NOT_SUPPORTED;

	/* Session identifies owner */
	*sess_ctx = ts_get_current_session();

	return TEE_SUCCESS;
}

static void close_session(void *sess)
{
	if (!indicator)
		return;

	mutex_lock(&indicator_mu);
	if (indicator->owner == sess && set_idle(indicator))
		/* Session gone, pins stay secure */
		indicator->owner = NULL;
	mutex_unlock(&indicator_mu);
}

static TEE_Result invoke_command(void *sess, uint32_t cmd, uint32_t ptypes,
				 TEE_Param params[TEE_NUM_PARAMS] __unused)
{
	switch (cmd) {
	case PTA_USER_INDICATOR_CMD_ACTIVATE:
		return cmd_activate(sess, ptypes);
	case PTA_USER_INDICATOR_CMD_DEACTIVATE:
		return cmd_deactivate(sess, ptypes);
	default:
		return TEE_ERROR_NOT_IMPLEMENTED;
	}
}

pseudo_ta_register(.uuid = PTA_USER_INDICATOR_UUID, .name = PTA_NAME,
		   .flags = PTA_DEFAULT_FLAGS | TA_FLAG_CONCURRENT,
		   .open_session_entry_point = open_session,
		   .close_session_entry_point = close_session,
		   .invoke_command_entry_point = invoke_command);

/* All access-controllers entries named name, at least one */
static TEE_Result get_firewall(const void *fdt, int node, const char *name,
			       struct firewall_query **fw)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	const char *s = NULL;
	size_t n = 0;
	int i = 0;

	for (i = 0; ; i++) {
		s = fdt_stringlist_get(fdt, node, "access-controllers-names",
				       i, NULL);
		if (!s)
			break;
		if (strcmp(s, name))
			continue;
		if (n == FW_MAX)
			return TEE_ERROR_GENERIC;
		res = firewall_dt_get_by_index(fdt, node, i, &fw[n]);
		if (res)
			return res;
		n++;
	}

	return n ? TEE_SUCCESS : TEE_ERROR_ITEM_NOT_FOUND;
}

static void indicator_free(struct user_indicator *p)
{
	size_t i = 0;

	for (i = 0; i < FW_MAX; i++) {
		firewall_put(p->fw_idle[i]);
		firewall_put(p->fw_active[i]);
	}
	/* Deferred probe may leave pin states NULL */
	if (p->pin_idle)
		pinctrl_free_state(p->pin_idle);
	if (p->pin_active)
		pinctrl_free_state(p->pin_active);
	free(p);
}

static TEE_Result user_indicator_probe(const void *fdt, int node,
				       const void *compat_data __unused)
{
	struct user_indicator *p = NULL;
	TEE_Result res = TEE_ERROR_GENERIC;

	if (indicator) {
		EMSG("Only one user indicator node is supported");
		return TEE_ERROR_GENERIC;
	}

	p = calloc(1, sizeof(*p));
	if (!p)
		return TEE_ERROR_OUT_OF_MEMORY;

	res = pinctrl_get_state_by_name(fdt, node, "active", &p->pin_active);
	if (!res)
		res = pinctrl_get_state_by_name(fdt, node, "idle",
						&p->pin_idle);
	if (!res)
		res = get_firewall(fdt, node, "active", p->fw_active);
	if (!res)
		res = get_firewall(fdt, node, "idle", p->fw_idle);
	if (res)
		goto err;

	mutex_lock(&indicator_mu);
	res = set_idle(p);
	mutex_unlock(&indicator_mu);
	if (res)
		goto err;

	indicator = p;

	return TEE_SUCCESS;
err:
	if (res != TEE_ERROR_DEFER_DRIVER_INIT)
		EMSG("User indicator probe failed: %#"PRIx32, res);
	indicator_free(p);

	return res;
}

static const struct dt_device_match user_indicator_match_table[] = {
	{ .compatible = "optee,user-indicator" },
	{ }
};

DEFINE_DT_DRIVER(user_indicator_dt_driver) = {
	.name = "user-indicator",
	.match_table = user_indicator_match_table,
	.probe = user_indicator_probe,
};
