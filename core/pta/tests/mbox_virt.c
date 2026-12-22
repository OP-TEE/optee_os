// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2024, STMicroelectronics
 */
#include <drivers/mailbox.h>
#include <drivers/mailbox_controller.h>
#include <kernel/mutex.h>
#include <kernel/spinlock.h>
#include <string.h>
#include <util.h>

#include "mbox_virt.h"

struct mbox_virt;

struct mbox_virt_chan {
	struct mbox_chan chan;
	struct mbox_virt *virt;
};

struct mbox_virt {
	struct mbox_controller_desc desc;
	struct mbox_controller *ctrl;
	struct mbox_virt_chan chans[MBOX_VIRT_CHAN_COUNT];
	enum mbox_virt_flavor flavor;
	/* Protects slot and slot_full */
	unsigned int lock;
	struct mbox_virt_msg slot;
	bool slot_full;
	TEE_Result error;
	struct mbox_virt_stats stats;
};

static struct mbox_virt virt_ctrls[MBOX_VIRT_FLAVOR_COUNT];
/* Serializes the first registration of a flavor */
static struct mutex virt_mutex = MUTEX_INITIALIZER;

static struct mbox_virt *virt_from_ctrl(const struct mbox_controller *ctrl)
{
	return mbox_controller_get_priv(ctrl);
}

static struct mbox_virt *virt_from_chan(const struct mbox_chan *chan)
{
	return container_of(chan, struct mbox_virt_chan, chan)->virt;
}

static TEE_Result virt_acquire_channel(struct mbox_controller *ctrl,
				       const uint32_t *args, size_t args_count,
				       struct mbox_chan **chan)
{
	struct mbox_virt *virt = virt_from_ctrl(ctrl);
	uint32_t index = args_count ? args[0] : 0;

	virt->stats.acquired++;
	virt->stats.last_args_count = args_count;
	virt->stats.last_arg0 = index;

	switch (virt->flavor) {
	case MBOX_VIRT_NULL_CHAN:
		*chan = NULL;
		break;
	case MBOX_VIRT_FAILING:
		if (virt->error)
			return virt->error;
		fallthrough;
	default:
		if (index >= MBOX_VIRT_CHAN_COUNT)
			return TEE_ERROR_ITEM_NOT_FOUND;
		*chan = &virt->chans[index].chan;
		break;
	}

	return TEE_SUCCESS;
}

static void virt_release_channel(struct mbox_chan *chan)
{
	virt_from_chan(chan)->stats.released++;
}

static TEE_Result virt_send_sync(const struct mbox_chan *chan, void *req)
{
	struct mbox_virt *virt = virt_from_chan(chan);
	uint32_t exceptions = 0;

	if (virt->flavor == MBOX_VIRT_FAILING && virt->error)
		return virt->error;

	exceptions = cpu_spin_lock_xsave(&virt->lock);
	if (virt->slot_full) {
		cpu_spin_unlock_xrestore(&virt->lock, exceptions);
		return TEE_ERROR_BUSY;
	}

	memcpy(&virt->slot, req, sizeof(virt->slot));
	virt->slot_full = true;
	virt->stats.sent++;
	cpu_spin_unlock_xrestore(&virt->lock, exceptions);

	return TEE_SUCCESS;
}

/* Take the pending message if any */
static bool virt_take_msg(struct mbox_virt *virt, void *req)
{
	uint32_t exceptions = 0;
	bool taken = false;

	exceptions = cpu_spin_lock_xsave(&virt->lock);
	if (virt->slot_full) {
		memcpy(req, &virt->slot, sizeof(virt->slot));
		virt->slot_full = false;
		virt->stats.received++;
		taken = true;
	}
	cpu_spin_unlock_xrestore(&virt->lock, exceptions);

	return taken;
}

static TEE_Result virt_recv_sync(const struct mbox_chan *chan, void *req)
{
	struct mbox_virt *virt = virt_from_chan(chan);

	if (virt->flavor == MBOX_VIRT_FAILING && virt->error)
		return virt->error;

	if (virt_take_msg(virt, req))
		return TEE_SUCCESS;

	return TEE_ERROR_NO_DATA;
}

static const struct mbox_controller_ops virt_ops_full = {
	.acquire_channel = virt_acquire_channel,
	.release_channel = virt_release_channel,
	.send_sync = virt_send_sync,
	.recv_sync = virt_recv_sync,
};

static const struct mbox_controller_ops virt_ops_no_recv = {
	.acquire_channel = virt_acquire_channel,
	.release_channel = virt_release_channel,
	.send_sync = virt_send_sync,
};

static const struct mbox_controller_ops virt_ops_no_free = {
	.acquire_channel = virt_acquire_channel,
	.send_sync = virt_send_sync,
	.recv_sync = virt_recv_sync,
};

static const struct mbox_controller_ops *virt_ops(enum mbox_virt_flavor flavor)
{
	switch (flavor) {
	case MBOX_VIRT_NO_RECV:
		return &virt_ops_no_recv;
	case MBOX_VIRT_NO_FREE:
		return &virt_ops_no_free;
	default:
		return &virt_ops_full;
	}
}

TEE_Result mbox_virt_get(enum mbox_virt_flavor flavor,
			 struct mbox_controller **ctrl)
{
	struct mbox_virt *virt = NULL;
	TEE_Result res = TEE_ERROR_GENERIC;
	size_t n = 0;

	if (flavor >= MBOX_VIRT_FLAVOR_COUNT || !ctrl)
		return TEE_ERROR_BAD_PARAMETERS;

	virt = &virt_ctrls[flavor];
	mutex_lock(&virt_mutex);
	if (!virt->ctrl) {
		virt->flavor = flavor;
		virt->desc.ops = virt_ops(flavor);
		virt->desc.priv = virt;
		for (n = 0; n < MBOX_VIRT_CHAN_COUNT; n++)
			virt->chans[n].virt = virt;
		res = mbox_controller_register(&virt->ctrl, &virt->desc);
		if (res) {
			virt->ctrl = NULL;
			goto out;
		}
	}

	*ctrl = virt->ctrl;
	res = TEE_SUCCESS;
out:
	mutex_unlock(&virt_mutex);

	return res;
}

struct mbox_virt_stats *mbox_virt_stats(struct mbox_controller *ctrl)
{
	return &virt_from_ctrl(ctrl)->stats;
}

void mbox_virt_set_error(struct mbox_controller *ctrl, TEE_Result res)
{
	virt_from_ctrl(ctrl)->error = res;
}

void mbox_virt_reset(struct mbox_controller *ctrl)
{
	struct mbox_virt *virt = virt_from_ctrl(ctrl);
	size_t n = 0;

	/* Channels left granted by a previous test case */
	for (n = 0; n < MBOX_VIRT_CHAN_COUNT; n++)
		mbox_release_channel(&virt->chans[n].chan);

	virt->error = TEE_SUCCESS;
	virt->slot_full = false;
	memset(&virt->stats, 0, sizeof(virt->stats));
}
