/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026, STMicroelectronics
 */

/**
 * @file
 *
 * @brief Inter-processor mailbox controller interface.
 */

#ifndef __DRIVERS_MAILBOX_CONTROLLER_H
#define __DRIVERS_MAILBOX_CONTROLLER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>

struct mbox_chan;

/* Registered mailbox controller, opaque to the controller drivers */
struct mbox_controller;

/*
 * struct mbox_controller_ops - service functions provided by a mailbox
 * controller. These operations are called by the mailbox framework to
 * implement the service on the controller, from thread context only.
 */
struct mbox_controller_ops {
	/**
	 * @brief Look up a channel of the controller.
	 *
	 * Called before the channel is claimed, possibly for a channel already
	 * granted to another consumer: it must not change the state of the
	 * controller or of the channel.
	 *
	 * @controller: Pointer to the mailbox controller.
	 * @args: Controller-specific channel specifier cells.
	 * @args_count: Number of cells in @args.
	 * @chan: Receives the controller-owned channel handle. The framework
	 *	  sets the controller of the channel. A channel already granted
	 *	  to a consumer is reported as TEE_ERROR_BUSY by the framework,
	 *	  without calling startup.
	 *
	 * @retval: TEE_ERROR_BAD_PARAMETERS for incorrect specifier.
	 * @retval: TEE_ERROR_ITEM_NOT_FOUND if no channel matches @args.
	 * @retval: TEE_SUCCESS on success.
	 */
	TEE_Result (*request_channel)(struct mbox_controller *controller,
				      const uint32_t *args, size_t args_count,
				      struct mbox_chan **chan);

	/**
	 * @brief Start a channel granted to a consumer (optional).
	 *
	 * Called once the channel is claimed, without the channel lock held,
	 * so the controller may wait for its remote.
	 *
	 * @chan: Pointer to mbox channel handle.
	 *
	 * @retval: TEE_SUCCESS on success. Another code on failure: the channel
	 *	    is released, shutdown is not called and the code is returned
	 *	    to the consumer.
	 */
	TEE_Result (*startup)(struct mbox_chan *chan);

	/**
	 * @brief Stop a channel before it is released (optional).
	 *
	 * Called when the consumer releases a channel that was started, while
	 * the channel is still granted.
	 *
	 * @chan: Pointer to mbox channel handle.
	 */
	void (*shutdown)(struct mbox_chan *chan);

	/**
	 * @brief Send an outgoing mailbox message (mandatory).
	 *
	 * May wait for the remote, for a time the controller bounds.
	 *
	 * @chan: Pointer to mbox channel handle.
	 * @req: Pointer to outgoing mbox request.
	 *
	 * @retval: TEE_ERROR_BAD_PARAMETERS for incorrect param.
	 * @retval: TEE_ERROR_BUSY if remote not ready for reception.
	 * @retval: TEE_ERROR_TIMEOUT if it waited and the remote did not reply.
	 * @retval: TEE_SUCCESS if send is success.
	 */
	TEE_Result (*send_sync)(const struct mbox_chan *chan, void *req);

	/**
	 * @brief Receive an incoming mailbox message (optional).
	 *
	 * May wait for a message, for a time the controller bounds.
	 *
	 * @chan: Pointer to mbox channel handle.
	 * @req: Pointer to incoming mbox request.
	 *
	 * @retval: TEE_ERROR_BAD_PARAMETERS for incorrect param.
	 * @retval: TEE_ERROR_NO_DATA if it does not wait and no message is
	 *	    available.
	 * @retval: TEE_ERROR_TIMEOUT if it waited and no message arrived.
	 * @retval: TEE_SUCCESS if receive is success.
	 */
	TEE_Result (*recv_sync)(const struct mbox_chan *chan, void *req);
};

/*
 * struct mbox_chan - Mailbox channel handle
 *
 * @controller: Mailbox controller owning the channel, set by the framework
 *	      when the channel is requested
 * @lock: Protects @acquired
 * @acquired: Channel granted to a consumer, managed by the framework
 */
struct mbox_chan {
	struct mbox_controller *controller;
	unsigned int lock;
	bool acquired;
};

/**
 * struct mbox_controller_desc - descriptor provided by a mailbox controller.
 *
 * @ops: Pointer to controller service operations.
 * @priv: Pointer to mailbox controller private info.
 */
struct mbox_controller_desc {
	const struct mbox_controller_ops *ops;
	void *priv;
};

/**
 * @brief Register a mailbox controller in the framework.
 *
 * @controller: Receives the registered controller.
 * @desc: Pointer to mailbox controller descriptor.
 *
 * @retval: Return TEE_SUCCESS on success or error return code.
 *
 * The mailbox framework keeps the @desc reference.
 */
TEE_Result mbox_controller_register(struct mbox_controller **controller,
				    const struct mbox_controller_desc *desc);

/**
 * @brief Get the private data of a mailbox controller.
 *
 * @controller: Controller given to the request_channel operation.
 *
 * @retval: The @priv pointer of the descriptor given at registration.
 */
void *mbox_controller_get_priv(const struct mbox_controller *controller);

#endif /* __DRIVERS_MAILBOX_CONTROLLER_H */
