// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026, Deadband Inc.
 */

/*
 * This pseudo TA lets trusted applications ask the user to confirm an
 * operation by pressing a button, see pta_user_presence.h.
 *
 * The PTA handles one GPIO button, described by a DT node compatible with
 * "optee,user-presence-gpio" and the following properties:
 * - gpios: Button GPIO, active when the button is pressed. When a TA arms a
 *   request, the PTA reapplies these flags and sets the pin as an input.
 *   With a GPIO driver that applies pull flags, this replaces any pull the
 *   normal world set. Otherwise the button needs an external pull.
 * - access-controllers, access-controllers-names: Optional firewall
 *   configurations named "armed" and "idle". "armed" must make the pin secure,
 *   and is applied when a TA arms a request. "idle" can hand the pin to the
 *   normal world, and the PTA applies it at probe time and when it releases
 *   a request.
 *
 * Without firewall configurations, the pin keeps its boot time configuration,
 * which must be secure, preventing a false press from the normal world.
 */

#include <assert.h>
#include <drivers/firewall_device.h>
#include <drivers/gpio.h>
#include <kernel/delay.h>
#include <kernel/dt.h>
#include <kernel/dt_driver.h>
#include <kernel/mutex.h>
#include <kernel/pseudo_ta.h>
#include <kernel/ts_manager.h>
#include <kernel/user_ta.h>
#include <libfdt.h>
#include <malloc.h>
#include <pta_user_presence.h>
#include <tee_api_defines.h>
#include <trace.h>

#define PTA_NAME "user_presence.pta"

/* timeout_init_us() takes a 32-bit number of microseconds */
static_assert(CFG_USER_PRESENCE_MAX_TIMEOUT_MS <= 4294967);

/*
 * struct user_presence - User presence button and its pending request
 * @gpio: Button GPIO, active when the button is pressed
 * @fw_armed: Firewall configuration for an armed request, or NULL
 * @fw_idle: Firewall configuration when no request is pending, or NULL
 * @owner: Session that owns the pending request, or NULL
 * @expire: Timeout tick counter at which the pending request expires
 * @released: True once a poll finds the button released
 */
struct user_presence {
	struct gpio *gpio;
	struct firewall_query *fw_armed;
	struct firewall_query *fw_idle;
	void *owner;
	uint64_t expire;
	bool released;
};

static struct user_presence *presence;
static struct mutex presence_mu = MUTEX_INITIALIZER;

static TEE_Result set_firewall(struct firewall_query *fw)
{
	TEE_Result res = TEE_SUCCESS;

	if (!fw)
		return TEE_SUCCESS;

	res = firewall_set_configuration(fw);
	if (res)
		EMSG("Firewall configuration failed: %#"PRIx32, res);

	return res;
}

/*
 * Caller must hold presence_mu.
 *
 * On failed idle firewall configuration, pin remains secure,
 * normal world loses access to button.
 */
static void release_request(void)
{
	presence->owner = NULL;
	set_firewall(presence->fw_idle);
}

static TEE_Result cmd_arm(void *sess, uint32_t ptypes,
			  TEE_Param params[TEE_NUM_PARAMS])
{
	uint32_t exp_pt = TEE_PARAM_TYPES(TEE_PARAM_TYPE_VALUE_INPUT,
					  TEE_PARAM_TYPE_NONE,
					  TEE_PARAM_TYPE_NONE,
					  TEE_PARAM_TYPE_NONE);
	uint32_t timeout_ms = 0;
	TEE_Result res = TEE_ERROR_GENERIC;

	if (ptypes != exp_pt)
		return TEE_ERROR_BAD_PARAMETERS;

	timeout_ms = params[0].value.a;
	if (!timeout_ms || timeout_ms > CFG_USER_PRESENCE_MAX_TIMEOUT_MS)
		return TEE_ERROR_BAD_PARAMETERS;

	mutex_lock(&presence_mu);

	/* Session can re-arm its own request or take over an expired one */
	if (presence->owner && presence->owner != sess &&
	    !timeout_elapsed(presence->expire)) {
		res = TEE_ERROR_BUSY;
		goto out;
	}

	res = set_firewall(presence->fw_armed);
	if (res)
		goto out;

	/* Reconfigure the pin in case changed by normal world */
	res = gpio_configure(presence->gpio, GPIO_IN);
	if (res) {
		release_request();
		goto out;
	}

	presence->owner = sess;
	presence->expire = timeout_init_us(timeout_ms * 1000);
	presence->released = false;
	res = TEE_SUCCESS;
out:
	mutex_unlock(&presence_mu);

	return res;
}

static TEE_Result cmd_poll(void *sess, uint32_t ptypes)
{
	TEE_Result res = TEE_ERROR_GENERIC;

	if (ptypes != TEE_PARAM_TYPES(TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE))
		return TEE_ERROR_BAD_PARAMETERS;

	mutex_lock(&presence_mu);

	if (presence->owner != sess) {
		res = TEE_ERROR_BAD_STATE;
		goto out;
	}

	if (timeout_elapsed(presence->expire)) {
		release_request();
		res = TEE_ERROR_TIMEOUT;
		goto out;
	}

	/* Accept a press only after a poll has found the button released */
	if (gpio_get_value(presence->gpio) == GPIO_LEVEL_LOW) {
		presence->released = true;
		res = TEE_ERROR_NO_DATA;
	} else if (presence->released) {
		release_request();
		res = TEE_SUCCESS;
	} else {
		res = TEE_ERROR_NO_DATA;
	}
out:
	mutex_unlock(&presence_mu);

	return res;
}

static TEE_Result cmd_disarm(void *sess, uint32_t ptypes)
{
	if (ptypes != TEE_PARAM_TYPES(TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE,
				      TEE_PARAM_TYPE_NONE, TEE_PARAM_TYPE_NONE))
		return TEE_ERROR_BAD_PARAMETERS;

	mutex_lock(&presence_mu);
	if (presence->owner == sess)
		release_request();
	mutex_unlock(&presence_mu);

	return TEE_SUCCESS;
}

static TEE_Result open_session(uint32_t ptypes __unused,
			       TEE_Param params[TEE_NUM_PARAMS] __unused,
			       void **sess_ctx)
{
	struct ts_session *caller = ts_get_calling_session();

	if (!caller || !is_user_ta_ctx(caller->ctx))
		return TEE_ERROR_ACCESS_DENIED;

	if (!presence)
		return TEE_ERROR_NOT_SUPPORTED;

	/* This PTA session uniquely identifies the owner of a request */
	*sess_ctx = ts_get_current_session();

	return TEE_SUCCESS;
}

static void close_session(void *sess)
{
	if (!presence)
		return;

	mutex_lock(&presence_mu);
	if (presence->owner == sess)
		release_request();
	mutex_unlock(&presence_mu);
}

static TEE_Result invoke_command(void *sess, uint32_t cmd, uint32_t ptypes,
				 TEE_Param params[TEE_NUM_PARAMS])
{
	switch (cmd) {
	case PTA_USER_PRESENCE_CMD_ARM:
		return cmd_arm(sess, ptypes, params);
	case PTA_USER_PRESENCE_CMD_POLL:
		return cmd_poll(sess, ptypes);
	case PTA_USER_PRESENCE_CMD_DISARM:
		return cmd_disarm(sess, ptypes);
	default:
		return TEE_ERROR_NOT_IMPLEMENTED;
	}
}

pseudo_ta_register(.uuid = PTA_USER_PRESENCE_UUID, .name = PTA_NAME,
		   .flags = PTA_DEFAULT_FLAGS | TA_FLAG_CONCURRENT,
		   .open_session_entry_point = open_session,
		   .close_session_entry_point = close_session,
		   .invoke_command_entry_point = invoke_command);

/*
 * Firewall configurations are optional. A node without an access-controllers
 * property also works with CFG_DRIVERS_FIREWALL disabled.
 */
static TEE_Result get_firewall(const void *fdt, int node, const char *name,
			       struct firewall_query **fw)
{
	*fw = NULL;

	if (!fdt_getprop(fdt, node, "access-controllers", NULL))
		return TEE_SUCCESS;

	return firewall_dt_get_by_name(fdt, node, name, fw);
}

static TEE_Result user_presence_probe(const void *fdt, int node,
				      const void *compat_data __unused)
{
	struct user_presence *p = NULL;
	TEE_Result res = TEE_ERROR_GENERIC;

	if (presence) {
		EMSG("Only one user presence node is supported");
		return TEE_ERROR_GENERIC;
	}

	p = calloc(1, sizeof(*p));
	if (!p)
		return TEE_ERROR_OUT_OF_MEMORY;

	res = gpio_dt_cfg_by_index(fdt, node, 0, NULL, GPIO_IN, &p->gpio);
	if (res)
		goto err;

	res = get_firewall(fdt, node, "armed", &p->fw_armed);
	if (res)
		goto err;

	res = get_firewall(fdt, node, "idle", &p->fw_idle);
	if (res)
		goto err;

	/* Apply the idle configuration since no request is pending at boot */
	res = set_firewall(p->fw_idle);
	if (res)
		goto err;

	presence = p;

	return TEE_SUCCESS;
err:
	if (res != TEE_ERROR_DEFER_DRIVER_INIT)
		EMSG("User presence probe failed: %#"PRIx32, res);
	firewall_put(p->fw_idle);
	firewall_put(p->fw_armed);
	gpio_put(p->gpio);
	free(p);

	return res;
}

static const struct dt_device_match user_presence_match_table[] = {
	{ .compatible = "optee,user-presence-gpio" },
	{ }
};

DEFINE_DT_DRIVER(user_presence_dt_driver) = {
	.name = "user-presence-gpio",
	.match_table = user_presence_match_table,
	.probe = user_presence_probe,
};
