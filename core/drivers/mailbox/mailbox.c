// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (C) 2026, STMicroelectronics
 */

#include <compiler.h>
#include <drivers/mailbox.h>
#include <drivers/mailbox_controller.h>
#include <kernel/dt_driver.h>
#include <kernel/mutex.h>
#include <libfdt.h>
#include <stdint.h>
#include <stdlib.h>
#include <util.h>

/*
 * struct mbox_controller - Registered mailbox controller
 * @desc: Mailbox controller descriptor
 */
struct mbox_controller {
	const struct mbox_controller_desc *desc;
	struct mutex lock;
};

/*
 * A channel handle is usable once the controller it refers to is fully
 * registered. Consumers get their handle from the device driver or from the
 * DT, hence a malformed handle is a programming error the API must reject
 * rather than dereference.
 */
static bool mbox_chan_is_valid(const struct mbox_chan *chan)
{
	return chan && chan->controller && chan->controller->desc &&
	       chan->controller->desc->ops;
}

/*
 * Transfers are only allowed on a channel granted to a consumer. The flag is
 * read without the lock: releasing a channel while a transfer is in progress
 * on it is a consumer error.
 */
static TEE_Result mbox_chan_check_transfer(const struct mbox_chan *chan,
					   void *req)
{
	if (!mbox_chan_is_valid(chan) || !req)
		return TEE_ERROR_BAD_PARAMETERS;

	if (!chan->acquired)
		return TEE_ERROR_BAD_STATE;

	return TEE_SUCCESS;
}

/* Driver interface */

static TEE_Result mbox_controller_register_internal(
					struct mbox_controller *controller,
					const struct mbox_controller_desc *desc)
{
	const struct mbox_controller_ops *ops = NULL;

	if (!desc || !desc->ops)
		return TEE_ERROR_BAD_PARAMETERS;

	/*
	 * Mandatory operations are checked once here so that the consumer API
	 * can call them without testing them on every request.
	 */
	ops = desc->ops;
	if (!ops->acquire_channel || !ops->send_sync)
		return TEE_ERROR_BAD_PARAMETERS;

	/* Fill controller */
	controller->desc = desc;
	mutex_init(&controller->lock);

	return TEE_SUCCESS;
}

TEE_Result mbox_controller_register(struct mbox_controller **controller,
				    const struct mbox_controller_desc *desc)
{
	TEE_Result res = TEE_ERROR_GENERIC;
	*controller = calloc(1, sizeof(**controller));
	if (!*controller)
		return TEE_ERROR_OUT_OF_MEMORY;
	res = mbox_controller_register_internal(*controller, desc);
	if (res) {
		free(*controller);
		*controller = NULL;
	}

	return res;
}

void *mbox_controller_get_priv(const struct mbox_controller *controller)
{
	return controller->desc->priv;
}

TEE_Result mbox_acquire_channel(struct mbox_controller *controller,
				const uint32_t *args, size_t args_count,
				struct mbox_chan **chan)
{
	const struct mbox_controller_ops *ops = NULL;
	TEE_Result res = TEE_ERROR_GENERIC;
	bool busy = false;

	if (!controller || !controller->desc || !controller->desc->ops ||
	    (args_count && !args) || !chan)
		return TEE_ERROR_BAD_PARAMETERS;

	ops = controller->desc->ops;
	*chan = NULL;
	mutex_lock(&controller->lock);
	res = ops->acquire_channel(controller, args, args_count, chan);
	if (res) {
		mutex_unlock(&controller->lock);
		return res;
	}

	if (!*chan) {
		mutex_unlock(&controller->lock);
		return TEE_ERROR_BAD_STATE;
	}

	busy = (*chan)->acquired;
	if (!busy) {
		(*chan)->acquired = true;
		(*chan)->controller = controller;
	}
	mutex_unlock(&controller->lock);

	if (busy) {
		*chan = NULL;
		return TEE_ERROR_BUSY;
	}

	return TEE_SUCCESS;
}

void mbox_release_channel(struct mbox_chan *chan)
{
	struct mbox_controller *controller = NULL;
	const struct mbox_controller_ops *ops = NULL;

	if (!mbox_chan_is_valid(chan))
		return;

	controller = chan->controller;
	mutex_lock(&controller->lock);
	if (!chan->acquired) {
		mutex_unlock(&controller->lock);
		return;
	}

	ops = controller->desc->ops;
	chan->acquired = false;
	if (ops->release_channel)
		ops->release_channel(chan);
	mutex_unlock(&controller->lock);
}

TEE_Result mbox_send_sync(const struct mbox_chan *handle, void *req)
{
	TEE_Result res = mbox_chan_check_transfer(handle, req);

	if (res)
		return res;

	return handle->controller->desc->ops->send_sync(handle, req);
}

TEE_Result mbox_recv_sync(const struct mbox_chan *handle, void *req)
{
	const struct mbox_controller_ops *ops = NULL;
	TEE_Result res = mbox_chan_check_transfer(handle, req);

	if (res)
		return res;

	ops = handle->controller->desc->ops;
	if (!ops->recv_sync)
		return TEE_ERROR_NOT_SUPPORTED;

	return ops->recv_sync(handle, req);
}

#ifdef CFG_DT
/* Translate a consumer "mboxes" specifier into a channel of the controller */
static TEE_Result mbox_dt_get_channel(struct dt_pargs *pargs, void *data,
				      void *device_ref)
{
	struct mbox_controller *controller = data;
	struct mbox_chan **chan = device_ref;

	return mbox_request_channel(controller, pargs->args,
				    pargs->args_count, chan);
}

TEE_Result mbox_dt_register_controller(const void *fdt, int nodeoffset,
				       const struct mbox_controller_desc *desc)
{
	struct mbox_controller *controller = NULL;
	TEE_Result res = TEE_ERROR_GENERIC;

	if (!fdt)
		return TEE_ERROR_BAD_PARAMETERS;

	res = mbox_controller_register(&controller, desc);
	if (res)
		return res;

	res = dt_driver_register_provider(fdt, nodeoffset,
					  mbox_dt_get_channel, controller,
					  DT_DRIVER_MAILBOX);
	if (res)
		free(controller);

	return res;
}

TEE_Result mbox_dt_request_channel_by_index(const void *fdt, int nodeoffset,
					    unsigned int index,
					    struct mbox_chan **chan)
{
	struct mbox_chan *out_chan = NULL;
	TEE_Result res = TEE_ERROR_GENERIC;

	if (!fdt || !chan)
		return TEE_ERROR_BAD_PARAMETERS;

	res = dt_driver_device_from_node_idx_prop("mboxes", fdt, nodeoffset,
						  index, DT_DRIVER_MAILBOX,
						  &out_chan);
	if (!res)
		*chan = out_chan;

	return res;
}

TEE_Result mbox_dt_request_channel_by_name(const void *fdt, int nodeoffset,
					   const char *name,
					   struct mbox_chan **chan)
{
	int index = 0;

	if (!fdt || !name || !chan)
		return TEE_ERROR_BAD_PARAMETERS;

	index = fdt_stringlist_search(fdt, nodeoffset, "mbox-names", name);
	if (index < 0)
		return TEE_ERROR_ITEM_NOT_FOUND;

	return mbox_dt_request_channel_by_index(fdt, nodeoffset, index, chan);
}
#endif /* CFG_DT */
