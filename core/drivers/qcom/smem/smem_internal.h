/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __SMEM_INTERNAL_H
#define __SMEM_INTERNAL_H

#include <assert.h>
#include <drivers/qcom/smem.h>
#include <mm/core_mmu.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <tee_api_defines.h>
#include <tee_api_types.h>
#include <util.h>

/*
 * BOOT info page: the first 4096 bytes of SMEM contain BOOT/static
 * version metadata.  This page is mapped during init to validate the
 * BOOT SMEM version.
 *
 * Layout of the first 4096 bytes:
 *   [0,   64): proc_comm[16]  - legacy IPC mechanism (16 x uint32_t)
 *   [64, 192): ver[32]        - version array (32 x uint32_t)
 *   [192, 4096): ...          - other static metadata
 *
 * The BOOT SMEM version is at ver[QCOM_SMEM_VERSION_BOOT_OFFSET].
 */
#define QCOM_SMEM_BOOT_INFO_SIZE SMALL_PAGE_SIZE

/* TOC page size: the TOC occupies the last 4096 bytes of SMEM. */
#define QCOM_SMEM_TOC_SIZE SMALL_PAGE_SIZE

/* Natural alignment of SMEM partitions, headers and items. */
#define QCOM_SMEM_ALIGN U(8)

/* Supported TOC version. */
#define QCOM_SMEM_TOC_VERSION U(1)

/* Maximum number of TOC entries processed (bounds the TOC walk). */
#define QCOM_SMEM_TOC_MAX_ENTRIES U(40)

/*
 * TOC magic: "$TOC" stored as a little-endian uint32_t.
 *   '$' = 0x24, 'T' = 0x54, 'O' = 0x4F, 'C' = 0x43
 */
#define QCOM_SMEM_TOC_MAGIC U(0x434F5424)

/*
 * Partition magic: "$PRT" stored as a little-endian uint32_t.
 *   '$' = 0x24, 'P' = 0x50, 'R' = 0x52, 'T' = 0x54
 */
#define QCOM_SMEM_PART_MAGIC U(0x54525024)

/* Canary value stored in every item header. */
#define QCOM_SMEM_ITEM_CANARY U(0xa5a5)

/*
 * BOOT SMEM version constants.
 *
 * The BOOT SMEM version word is stored at index QCOM_SMEM_VERSION_BOOT_OFFSET
 * within the ver[] array of struct qcom_smem_static_header.
 *
 * Version word format:
 *   bits [31:16] = major version
 *   bits [15:0]  = minor version
 *
 * This driver supports major version 0x000C (12).
 * Minor version differences are accepted if the layout is compatible.
 */
#define QCOM_SMEM_VERSION_ID U(0x000C0001)
#define QCOM_SMEM_MAJOR_VERSION_MASK U(0xffff0000)
#define QCOM_SMEM_MINOR_VERSION_MASK U(0x0000ffff)
#define QCOM_SMEM_VERSION_BOOT_OFFSET U(7)

/*
 * Internal multi-host partition marker.
 * A TOC entry with host0 == host1 == QCOM_SMEM_HOST_MULTIHOST describes
 * a multi-host partition whose membership is encoded in hosts_bitmap.
 * Not exposed publicly.
 */
#define QCOM_SMEM_HOST_MULTIHOST U(0xfffc)

/*
 * Host-ID encoding
 *
 * A regular host ID is a 16-bit value encoded as:
 *
 *   bits [5:0]   proc_id   (6 bits, values 0-63)
 *   bits [9:6]   proc_num  (4 bits, values 0-15)
 *   bits [12:10] pd_num    (3 bits, values 0-7)
 *   bits [15:13] chiplet   (3 bits, values 0-7)
 *
 * Special values that must never be produced by qcom_smem_host_id():
 *   QCOM_SMEM_HOST_COMMON    = 0xfffe
 *   QCOM_SMEM_HOST_INVALID   = 0xffff
 *   QCOM_SMEM_HOST_MULTIHOST = 0xfffc
 */

#define HOST_PROC_ID_BITS U(6)
#define HOST_PROC_NUM_BITS U(4)
#define HOST_PD_NUM_BITS U(3)
#define HOST_CHIPLET_BITS U(3)

#define HOST_PROC_ID_SHIFT U(0)
#define HOST_PROC_NUM_SHIFT U(6)
#define HOST_PD_NUM_SHIFT U(10)
#define HOST_CHIPLET_SHIFT U(13)

#define HOST_PROC_ID_MASK (BIT32(HOST_PROC_ID_BITS) - 1)
#define HOST_PROC_NUM_MASK (BIT32(HOST_PROC_NUM_BITS) - 1)
#define HOST_PD_NUM_MASK (BIT32(HOST_PD_NUM_BITS) - 1)
#define HOST_CHIPLET_MASK (BIT32(HOST_CHIPLET_BITS) - 1)

/* Processor ID of OP-TEE, used to construct the local host ID. */
#define QCOM_SMEM_PROC_TZ U(7)

/*
 * qcom_smem_host_id() - Construct a SMEM host identifier.
 * @proc_id:  [in]  processor ID (e.g. QCOM_SMEM_PROC_TZ)
 * @proc_num: [in]  processor instance number
 * @pd_num:   [in]  protection-domain number
 * @chiplet:  [in]  chiplet identifier
 * @host:     [out] output host identifier (must not be NULL)
 *
 * Return:
 *   TEE_SUCCESS               success
 *   TEE_ERROR_BAD_PARAMETERS  @host is NULL, any parameter is out of range,
 *                             or the encoded value would collide with a
 *                             reserved host identifier
 */
TEE_Result qcom_smem_host_id(uint16_t proc_id, uint16_t proc_num,
			     uint16_t pd_num, uint16_t chiplet, uint16_t *host);

/*
 * struct qcom_smem_static_header - Static header at the start of SMEM
 * @proc_comm: Legacy IPC words
 * @ver:       Version words, one per SMEM subsystem. Index
 *             QCOM_SMEM_VERSION_BOOT_OFFSET holds the BOOT SMEM version
 *             validated during init.
 *
 * The remaining bytes of the first 4096-byte page, [192, 4096), hold other
 * static metadata that this driver does not use.
 */
struct qcom_smem_static_header {
	uint32_t proc_comm[16];
	uint32_t ver[32];
};

/*
 * struct qcom_smem_toc_header - SMEM partition table (TOC) header
 * @magic:         Must equal QCOM_SMEM_TOC_MAGIC
 * @version:       Must equal QCOM_SMEM_TOC_VERSION
 * @num_entries:   Number of struct qcom_smem_toc_entry records that follow
 * @minor_version: Informational minor version
 * @reserved:      Reserved, not validated
 *
 * Located at smem_base + smem_size - QCOM_SMEM_TOC_SIZE and immediately
 * followed by the array of struct qcom_smem_toc_entry.
 */
struct qcom_smem_toc_header {
	uint32_t magic;
	uint32_t version;
	uint32_t num_entries;
	uint32_t minor_version;
	uint32_t reserved[4];
};

/*
 * struct qcom_smem_toc_entry - Entry in the SMEM partition table
 * @offset:          Byte offset of the partition from the SMEM base
 * @size:            Partition size in bytes
 * @flags:           Reserved flags
 * @host0:           First host identifier
 * @host1:           Second host identifier
 * @size_cacheline:  Alignment of cached items (0 = default)
 * @reserved:        Reserved, not validated
 * @exclusion_sizes: Per-host exclusion sizes
 *
 * Entries immediately follow struct qcom_smem_toc_header in memory.
 */
struct qcom_smem_toc_entry {
	uint32_t offset;
	uint32_t size;
	uint32_t flags;
	uint16_t host0;
	uint16_t host1;
	uint32_t size_cacheline;
	uint32_t reserved[3];
	uint32_t exclusion_sizes[4];
};

/*
 * struct qcom_smem_partition_header - Header at the start of each partition
 * @magic:                Must equal QCOM_SMEM_PART_MAGIC
 * @host0:                First host identifier
 * @host1:                Second host identifier
 * @size:                 Total partition size in bytes
 * @offset_free_uncached: End of the uncached region, which grows upward
 *                        from the end of this header
 * @offset_free_cached:   Start of the cached region, which grows downward
 *                        from the end of the partition
 * @reserved:             Reserved, not validated
 */
struct qcom_smem_partition_header {
	uint32_t magic;
	uint16_t host0;
	uint16_t host1;
	uint32_t size;
	uint32_t offset_free_uncached;
	uint32_t offset_free_cached;
	uint32_t reserved[3];
};

/*
 * struct qcom_smem_item_header - Header preceding each SMEM item
 * @canary:         Must equal QCOM_SMEM_ITEM_CANARY
 * @item:           SMEM item identifier
 * @size:           Total rounded size of the data, including @padding_data
 * @padding_data:   Unused bytes at the end of the data
 * @padding_header: Alignment gap between this header and the data
 * @reserved:       Reserved, not validated
 *
 * Uncached item layout (growing upward from the partition header):
 *   [qcom_smem_item_header][padding_header bytes][data][padding_data bytes]
 *
 * Data address:  ptr + sizeof(header) + padding_header
 * Data size:     size - padding_data
 * Next header:   ptr + sizeof(header) + padding_header + size
 */
struct qcom_smem_item_header {
	uint16_t canary;
	uint16_t item;
	uint32_t size;
	uint16_t padding_data;
	uint16_t padding_header;
	uint32_t reserved;
};

/* Compile-time size assertions - catch layout regressions immediately. */
static_assert(sizeof(struct qcom_smem_static_header) == 192);
static_assert(sizeof(struct qcom_smem_toc_header) == 32);
static_assert(sizeof(struct qcom_smem_toc_entry) == 48);
static_assert(sizeof(struct qcom_smem_partition_header) == 32);
static_assert(sizeof(struct qcom_smem_item_header) == 16);
static_assert(sizeof(struct qcom_smem_toc_header) +
	      QCOM_SMEM_TOC_MAX_ENTRIES * sizeof(struct qcom_smem_toc_entry) <=
	      QCOM_SMEM_TOC_SIZE);

/*
 * struct qcom_smem_part - partition validated and mapped at init.
 * @offset: byte offset of the partition from the SMEM base
 * @size:   partition size in bytes, equal to the mapped size
 * @host0:  first host identifier
 * @host1:  second host identifier
 *
 * Secure copy of a TOC entry
 */
struct qcom_smem_part {
	uint32_t offset;
	uint32_t size;
	uint16_t host0;
	uint16_t host1;
};

/*
 * struct qcom_smem_info - SMEM driver state
 * @initialized:        True once qcom_smem_init() has completed successfully
 * @local_host:         SMEM host ID of OP-TEE
 * @max_items:          Upper bound (exclusive) for item IDs
 * @smem_size:          Total SMEM size in bytes
 * @toc_offset:         Byte offset of the TOC from the SMEM base
 * @num_parts:          Number of partitions recorded at init
 * @parts:              Partition metadata validated at init
 * @common_part_offset: Byte offset of the common partition from the SMEM base
 * @common_part_size:   Size of the common partition in bytes
 */
struct qcom_smem_info {
	bool initialized;
	uint16_t local_host;
	uint16_t max_items;
	uint32_t smem_size;
	uint32_t toc_offset;
	uint32_t num_parts;
	struct qcom_smem_part parts[QCOM_SMEM_TOC_MAX_ENTRIES];
	uint32_t common_part_offset;
	uint32_t common_part_size;
};

#endif /* __SMEM_INTERNAL_H */
