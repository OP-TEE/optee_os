/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Texas Instruments SCI Transport Protocol Header
 *
 * Copyright (C) 2018-2025 Texas Instruments Incorporated - https://www.ti.com/
 */

#ifndef TI_SCI_TRANSPORT_H
#define TI_SCI_TRANSPORT_H

#include <drivers/mailbox.h>
#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>

#define THREAD_DIR_TX (0)
#define THREAD_DIR_RX (1)

/**
 * struct ti_sci_msg - TISCI message structure
 * @len: Length of data in the Buffer
 * @buf: Buffer pointer
 *
 * This is the structure for data exchanged with mbox_{send,recv}_sync()
 */
struct ti_sci_msg {
	size_t len;
	uint8_t *buf;
};

/**
 * ti_sci_mbox_init() - Register the TISCI mailbox controller
 * @chan: Receives the channel to exchange struct ti_sci_msg with mbox_*_sync()
 *
 * Implemented by the TISCI transport selected at build time, Secure Proxy
 * (sec_proxy.c) or K3 mailbox (mailbox.c), each being a mailbox controller.
 */
TEE_Result ti_sci_mbox_init(struct mbox_chan **chan);

#endif /* TI_SCI_TRANSPORT_H */
