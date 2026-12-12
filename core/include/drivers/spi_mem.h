/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __DRIVERS_SPI_MEM_H
#define __DRIVERS_SPI_MEM_H

#include <spi.h>
#include <stdint.h>
#include <tee_api_types.h>

/*
 * SPI memory interface
 *
 * A SPI memory operation is one command sent to a memory device such as a
 * SPI-NOR flash, made of up to four phases sent with chip-select asserted:
 * an opcode, an address, dummy cycles and a data transfer. All phases use a
 * single line; dual, quad and octal phases are to be added with the first
 * controller driver that supports them.
 *
 * Controller drivers implement struct spi_mem_ctrl_ops and give memory
 * device drivers a struct spi_mem for each device they drive.
 *
 * The interface follows the Linux and U-Boot spi-mem layer so controller
 * drivers can be ported with little change. Callers serialize accesses to
 * a device; the interface does not lock.
 */

enum spi_mem_data_dir {
	SPI_MEM_NO_DATA,
	SPI_MEM_DATA_IN,
	SPI_MEM_DATA_OUT,
};

/**
 * struct spi_mem_op - SPI memory operation
 *
 * @cmd.opcode: Opcode
 * @addr.nbytes: Address size in bytes: 0, 3 or 4; 0 means no address phase
 * @addr.val: Address, sent most significant byte first
 * @dummy.nbytes: Number of dummy bytes; 0 means no dummy phase
 * @data.dir: Data direction, SPI_MEM_NO_DATA when there is no data phase
 * @data.nbytes: Number of data bytes
 * @data.buf.in: Input buffer when @data.dir is SPI_MEM_DATA_IN
 * @data.buf.out: Output buffer when @data.dir is SPI_MEM_DATA_OUT
 */
struct spi_mem_op {
	struct {
		uint8_t opcode;
	} cmd;
	struct {
		uint8_t nbytes;
		uint32_t val;
	} addr;
	struct {
		uint8_t nbytes;
	} dummy;
	struct {
		enum spi_mem_data_dir dir;
		size_t nbytes;
		union {
			void *in;
			const void *out;
		} buf;
	} data;
};

struct spi_mem;

/**
 * struct spi_mem_ctrl_ops - Operations provided by SPI memory controllers
 *
 * @exec_op: Execute one SPI memory operation on @mem
 * @max_xfer_size: Largest data phase in bytes the controller can execute in
 *	one operation
 *
 * Both operations are mandatory.
 */
struct spi_mem_ctrl_ops {
	TEE_Result (*exec_op)(struct spi_mem *mem, const struct spi_mem_op *op);
	size_t (*max_xfer_size)(struct spi_mem *mem);
};

/**
 * struct spi_mem_ctrl - SPI memory controller
 *
 * @ops: Operations associated to the controller
 */
struct spi_mem_ctrl {
	const struct spi_mem_ctrl_ops *ops;
};

/**
 * struct spi_mem - SPI memory device on a controller
 *
 * @ctrl: Controller the device is connected to
 */
struct spi_mem {
	struct spi_mem_ctrl *ctrl;
};

#ifdef CFG_DRIVERS_SPI_MEM
/**
 * spi_mem_exec_op() - Execute a SPI memory operation
 *
 * @mem: SPI memory device
 * @op: Operation to execute
 *
 * Return TEE_SUCCESS on success
 * Return TEE_ERROR_BAD_PARAMETERS if @op is not well formed
 * Return TEE_ERROR_NOT_SUPPORTED if the data phase is larger than
 *	spi_mem_max_xfer_size()
 * Return another TEE_Result compliant code on controller error
 */
TEE_Result spi_mem_exec_op(struct spi_mem *mem, const struct spi_mem_op *op);

/**
 * spi_mem_max_xfer_size() - Largest data phase the controller can execute
 *
 * @mem: SPI memory device
 *
 * Return the maximum data phase size in bytes
 */
size_t spi_mem_max_xfer_size(struct spi_mem *mem);

/**
 * spi_mem_legacy_get_dev() - Create a SPI memory device on a legacy
 *	struct spi_chip controller
 *
 * @chip: Configured legacy SPI controller, for example pl022 or ls_dspi
 * @out_mem: Output SPI memory device upon success
 *
 * Each operation is sent as one spi_ops::txrx8() transfer between
 * spi_ops::start() and spi_ops::end(), so the controller keeps chip-select
 * asserted for the whole operation.
 *
 * Return a TEE_Result compliant code
 */
TEE_Result spi_mem_legacy_get_dev(struct spi_chip *chip,
				  struct spi_mem **out_mem);

/**
 * spi_mem_legacy_free_dev() - Free a device from spi_mem_legacy_get_dev()
 *
 * @mem: SPI memory device, may be NULL
 */
void spi_mem_legacy_free_dev(struct spi_mem *mem);
#else
static inline TEE_Result spi_mem_exec_op(struct spi_mem *mem __unused,
					 const struct spi_mem_op *op __unused)
{
	return TEE_ERROR_NOT_SUPPORTED;
}

static inline size_t spi_mem_max_xfer_size(struct spi_mem *mem __unused)
{
	return 0;
}

static inline TEE_Result
spi_mem_legacy_get_dev(struct spi_chip *chip __unused,
		       struct spi_mem **out_mem __unused)
{
	return TEE_ERROR_NOT_SUPPORTED;
}

static inline void spi_mem_legacy_free_dev(struct spi_mem *mem __unused)
{
}
#endif /* CFG_DRIVERS_SPI_MEM */

#endif /* __DRIVERS_SPI_MEM_H */
