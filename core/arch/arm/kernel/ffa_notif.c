// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#include <ffa.h>
#include <kernel/dt.h>
#include <kernel/ffa_notif.h>
#include <kernel/interrupt.h>
#include <kernel/misc.h>
#include <kernel/spinlock.h>
#include <kernel/thread.h>
#include <kernel/thread_spmc.h>
#include <libfdt.h>
#include <util.h>

#include "ffa_private.h"

struct sp_notif_binding {
	ffa_notif_cb callback;
	void *data;
	uint16_t sender;
};

static uint16_t local_sp_id;
static bool recv_ready;

/* Protect the bindings across changes to the SPMC's notification bitmap. */
static unsigned int notif_lock = SPINLOCK_UNLOCK;
static struct sp_notif_binding sp_bindings[FFA_NOTIF_BITMAP_BITS];
static bool dispatching;
static uint64_t pending_sp_bits;

static enum itr_return handle_npi(struct itr_handler *handler __unused)
{
	/*
	 * The NPI may arrive during an unrelated call. Rely on the SPMC
	 * to keep the bits pending until the yielding call retrieves them
	 * with FFA_NOTIFICATION_GET.
	 */
	return ITRR_HANDLED;
}

bool ffa_notif_is_ready(void)
{
	return recv_ready;
}

static bool valid_notif_peer(uint16_t peer, unsigned int bit)
{
	return bit < ARRAY_SIZE(sp_bindings) && peer >= FFA_SWD_ID_MIN &&
	       peer != local_sp_id && !spmc_is_reserved_id(peer);
}

static TEE_Result update_binding(uint32_t fid, uint16_t sender, uint64_t bitmap)
{
	uint32_t ids = SHIFT_U32(sender, 16) | local_sp_id;
	int rc = ffa_simple_call(fid, ids, 0, low32_from_64(bitmap),
				 high32_from_64(bitmap));

	return ffa_to_tee_result(rc);
}

/* The receiver owns the binding and chooses a bit in its SP bitmap. */
TEE_Result ffa_notif_bind(uint16_t sender, unsigned int bit,
			  ffa_notif_cb callback, void *data)
{
	struct sp_notif_binding *binding = NULL;
	uint32_t exceptions = 0;
	TEE_Result res = TEE_ERROR_BUSY;

	if (!ffa_notif_is_ready())
		return TEE_ERROR_NOT_SUPPORTED;
	if (!callback || !valid_notif_peer(sender, bit))
		return TEE_ERROR_BAD_PARAMETERS;

	binding = &sp_bindings[bit];
	exceptions = cpu_spin_lock_xsave(&notif_lock);
	if (binding->callback)
		goto out;

	res = update_binding(FFA_NOTIFICATION_BIND, sender, BIT64(bit));
	if (!res) {
		binding->sender = sender;
		binding->callback = callback;
		binding->data = data;
	}

out:
	cpu_spin_unlock_xrestore(&notif_lock, exceptions);

	return res;
}

TEE_Result ffa_notif_unbind(uint16_t sender, unsigned int bit)
{
	struct sp_notif_binding *binding = NULL;
	uint32_t exceptions = 0;
	TEE_Result res = TEE_ERROR_ITEM_NOT_FOUND;

	if (!ffa_notif_is_ready())
		return TEE_ERROR_NOT_SUPPORTED;
	if (!valid_notif_peer(sender, bit))
		return TEE_ERROR_BAD_PARAMETERS;

	binding = &sp_bindings[bit];
	exceptions = cpu_spin_lock_xsave(&notif_lock);
	if (binding->sender != sender)
		goto out;

	res = update_binding(FFA_NOTIFICATION_UNBIND, sender, BIT64(bit));
	if (!res) {
		pending_sp_bits &= ~BIT64(bit);
		binding->sender = 0;
		binding->callback = NULL;
		binding->data = NULL;
	}

out:
	cpu_spin_unlock_xrestore(&notif_lock, exceptions);

	return res;
}

TEE_Result ffa_notif_send(uint16_t receiver, unsigned int bit)
{
	int rc = 0;

	if (!local_sp_id)
		return TEE_ERROR_NOT_SUPPORTED;
	if (!valid_notif_peer(receiver, bit))
		return TEE_ERROR_BAD_PARAMETERS;

	rc = ffa_set_notification(receiver, local_sp_id, 0, BIT64(bit));

	return ffa_to_tee_result(rc);
}

/* Called from entry_std.c. */
TEE_Result ffa_notif_dispatch(void)
{
	struct thread_smc_args args = {
		.a0 = FFA_NOTIFICATION_GET,
		.a2 = FFA_NOTIF_FLAG_BITMAP_SP,
	};
	uint32_t exceptions = 0;
	unsigned int bit = 0;
	TEE_Result res = TEE_SUCCESS;

	if (!ffa_notif_is_ready())
		return TEE_ERROR_NOT_SUPPORTED;

	exceptions = cpu_spin_lock_xsave(&notif_lock);
	/* Keep dispatch serialized while callbacks run without notif_lock. */
	if (dispatching) {
		res = TEE_ERROR_BUSY;
		goto out;
	}

	/* Current vCPU ID in [31:16] and the receiver ID in [15:0]. */
	args.a1 = SHIFT_U32(get_core_pos(), 16) | local_sp_id;
	thread_smccc(&args);
	res = ffa_call_result(&args);
	if (res)
		goto out;

	dispatching = true;
	pending_sp_bits = reg_pair_to_64(args.a3, args.a2);
	for (bit = 0; pending_sp_bits; bit++) {
		struct sp_notif_binding binding = { };

		if (!(pending_sp_bits & BIT64(bit)))
			continue;

		pending_sp_bits &= ~BIT64(bit);
		/* The callback may unbind itself during dispatch. */
		binding = sp_bindings[bit];
		if (binding.callback) {
			cpu_spin_unlock_xrestore(&notif_lock, exceptions);
			binding.callback(binding.sender, bit, binding.data);
			exceptions = cpu_spin_lock_xsave(&notif_lock);
		}
	}
	dispatching = false;

out:
	cpu_spin_unlock_xrestore(&notif_lock, exceptions);

	return res;
}

void ffa_notif_init(uint16_t sp_id)
{
	static struct itr_handler npi = { .handler = handle_npi };
	struct itr_chip *chip = interrupt_get_main_chip_may_fail();
	struct thread_smc_args args = {
		.a0 = FFA_FEATURES,
		.a1 = FFA_FEATURE_NOTIF_PEND_INTR,
	};

	local_sp_id = sp_id;
	if (!chip ||
	    !fdt_getprop(get_manifest_dt(), 0, "notification-support", NULL))
		return;

	if (ffa_features(FFA_NOTIFICATION_BIND) ||
	    ffa_features(FFA_NOTIFICATION_UNBIND) ||
	    ffa_features(FFA_NOTIFICATION_GET))
		return;

	thread_smccc(&args);
	if (ffa_call_result(&args))
		return;

	npi.it = args.a2;
	if (interrupt_add_handler_with_chip(chip, &npi))
		return;

	recv_ready = true;
}
