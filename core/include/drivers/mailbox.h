/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (C) 2026, STMicroelectronics
 */

/**
 * @file
 *
 * @brief inter-processor mailbox communication framework.
 *
 * Call these functions from thread context only: the controller operations
 * they run may wait or take a mutex.
 */

#ifndef __DRIVERS_MAILBOX_H
#define __DRIVERS_MAILBOX_H

#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>

/*
 * struct mbox_chan - opaque handle for a mailbox channel.
 */
struct mbox_chan;
struct mbox_controller;

/**
 * @brief Request a mailbox channel from a specific controller.
 *
 * @controller: Mailbox controller providing the channel.
 * @args: Controller-specific channel specifier cells.
 * @args_count: Number of cells in @args.
 * @chan: Receives the requested channel handle, NULL on failure.
 *
 * The provider defines the meaning of @args. The array is only needed for
 * this call; a provider retaining the specifier must copy it.
 *
 * A channel is granted to a single consumer until it is released with
 * mbox_free_channel(). The call may wait while the controller starts the
 * channel; if that fails the channel is not granted and the error is returned.
 *
 * @retval: TEE_ERROR_BUSY if the channel is already granted.
 * @retval: TEE_SUCCESS on success.
 * @retval: Another error code on failure.
 */
TEE_Result mbox_request_channel(struct mbox_controller *controller,
				const uint32_t *args, size_t args_count,
				struct mbox_chan **chan);

/**
 * @brief Release a mailbox channel so that it can be requested again.
 *
 * @chan: Channel handle obtained with mbox_request_channel(). The handle
 *	  must not be used after the call. Releasing a channel not granted
 *	  has no effect. The same handle must not be released concurrently.
 */
void mbox_free_channel(struct mbox_chan *chan);

/**
 * @brief Send a message over a mailbox channel.
 *
 * The format of @req is defined by the controller driver. The driver may
 * also report a result in @req, for instance when the send operation is a
 * request/response transaction.
 *
 * The controller driver defines whether the call waits for the remote, and
 * for how long.
 *
 * @handle: Pointer to mbox channel handle.
 * @req: Pointer to the mailbox request to send.
 *
 * @retval: TEE_ERROR_BUSY if the remote is not ready for reception.
 * @retval: TEE_ERROR_TIMEOUT if the call waited and the remote did not reply.
 * @retval: TEE_ERROR_BAD_PARAMETERS if there was a bad parameter.
 * @retval: TEE_ERROR_BAD_STATE if the channel is not granted.
 * @retval: TEE_SUCCESS on success.
 * @retval: Another error code reported by the controller driver.
 */
TEE_Result mbox_send_sync(const struct mbox_chan *handle, void *req);

/**
 * @brief Receive a message over a mailbox channel.
 *
 * This API consumes the incoming message if any. The format of @req is
 * defined by the controller driver.
 *
 * The controller driver defines whether the call waits for a message, and for
 * how long.
 *
 * @handle: Pointer to mbox channel handle.
 * @req: Pointer to the mailbox request filled with the received message.
 *
 * @retval: TEE_ERROR_NO_DATA if the call does not wait and no message is
 *	    available.
 * @retval: TEE_ERROR_TIMEOUT if the call waited and no message arrived.
 * @retval: TEE_ERROR_NOT_SUPPORTED if the controller cannot receive.
 * @retval: TEE_ERROR_BAD_PARAMETERS if there was a bad parameter.
 * @retval: TEE_ERROR_BAD_STATE if the channel is not granted.
 * @retval: TEE_SUCCESS on success.
 * @retval: Another error code reported by the controller driver.
 */
TEE_Result mbox_recv_sync(const struct mbox_chan *handle, void *req);

#endif /* __DRIVERS_MAILBOX_H */
