// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 *
 * QTI ICB (Interconnect Bus) driver - Shikra target data.
 *
 * Shikra votes the 3 routes exercised by the SPI client
 * (platform/shikra/qcom_geni_spi_config.c): APPSS_PROC->QUP_0,
 * QUP_CORE_0->QUP_CORE_0, and QUP_0->EBI1; plus CRYPTO_CORE0->EBI1 for the
 * GPCE crypto engine's secure-world DDR vote (OP-TEE/optee_os#8194). Nodes
 * and routes not reachable from those 4 are intentionally omitted.
 */

#include <util.h>

#include "icbuarbi.h"

/* CLOCK DECLARATIONS */
/* CNOC */
static uint32_t clock_cnoc_reqs[2] = {0};
static struct icb_clock clock_cnoc_info = {
	.name = "/clk/cnoc",
	.id = NULL,
	.dirty = false,
	.state = 0,
	.num_requests = ARRAY_SIZE(clock_cnoc_reqs),
	.requests = clock_cnoc_reqs,
};

/* MASTER DECLARATIONS */
/* QUP0_CORE_MASTER */
static struct icb_master master_qup0_core_master = {
	.id = ICBID_MASTER_QUP_CORE_0,
	.remote = true,
	.width = 4,
};

/* CRYPTO_C0 */
static struct icb_master master_crypto_c0 = {
	.id = ICBID_MASTER_CRYPTO_CORE0,
	.remote = true,
	.width = 8,
};

/* QNM_SNOC_CNOC */
static struct icb_clock_handle master_qnm_snoc_cnoc_clocks[1] = {
	{ .clock = &clock_cnoc_info, .index = 0 },
};

static struct icb_master master_qnm_snoc_cnoc = {
	.id = ICBID_MASTER_SNOC_CNOC,
	.remote = false,
	.width = 8,
	.num_clocks = ARRAY_SIZE(master_qnm_snoc_cnoc_clocks),
	.clocks = master_qnm_snoc_cnoc_clocks,
};

/* LLCC_MC */
static struct icb_master master_llcc_mc = {
	.id = ICBID_MASTER_LLCC,
	.remote = true,
	.width = 4,
};

/* QNM_SNOC_SF */
static struct icb_master master_qnm_snoc_sf = {
	.id = ICBID_MASTER_SNOC_SF_MEM_NOC,
	.remote = true,
	.width = 16,
};

/* XM_APPS */
static struct icb_master master_xm_apps = {
	.id = ICBID_MASTER_APPSS_PROC,
	.remote = true,
	.width = 16,
};

/* QNM_ANOC_SNOC */
static struct icb_master master_qnm_anoc_snoc = {
	.id = ICBID_MASTER_ANOC_SNOC,
	.remote = true,
	.width = 16,
};

/* QNM_MEMNOC_SNOC */
static struct icb_master master_qnm_memnoc_snoc = {
	.id = ICBID_MASTER_MEMNOC_SNOC,
	.remote = true,
	.width = 8,
};

/* MAS_CR_VIRT_A1NOC */
static struct icb_master master_mas_cr_virt_a1noc = {
	.id = ICBID_MASTER_CRVIRT_A1NOC,
	.remote = true,
	.width = 8,
};

/* QHM_QUP0 */
static struct icb_master master_qhm_qup0 = {
	.id = ICBID_MASTER_QUP_0,
	.remote = true,
	.width = 4,
};

/* SLAVE DECLARATIONS */
/* QUP0_CORE_SLAVE */
static struct icb_slave slave_qup0_core_slave = {
	.id = ICBID_SLAVE_QUP_CORE_0,
	.remote = true,
	.width = 4,
};

/* SLV_CR_VIRT_A1NOC */
static struct icb_slave slave_slv_cr_virt_a1noc = {
	.id = ICBID_SLAVE_CRVIRT_A1NOC,
	.remote = true,
	.width = 8,
};

/* QHS_QUP0 */
static struct icb_clock_handle slave_qhs_qup0_clocks[1] = {
	{ .clock = &clock_cnoc_info, .index = 1 },
};

static struct icb_slave slave_qhs_qup0 = {
	.id = ICBID_SLAVE_QUP_0,
	.remote = false,
	.width = 4,
	.num_clocks = ARRAY_SIZE(slave_qhs_qup0_clocks),
	.clocks = slave_qhs_qup0_clocks,
};

/* EBI */
static struct icb_slave slave_ebi = {
	.id = ICBID_SLAVE_EBI1,
	.remote = true,
	.width = 4,
};

/* QNS_LLCC */
static struct icb_slave slave_qns_llcc = {
	.id = ICBID_SLAVE_LLCC,
	.remote = true,
	.width = 16,
};

/* QNS_MEMNOC_SNOC */
static struct icb_slave slave_qns_memnoc_snoc = {
	.id = ICBID_SLAVE_MEMNOC_SNOC,
	.remote = true,
	.width = 8,
};

/* QNS_MEMNOC_SF */
static struct icb_slave slave_qns_memnoc_sf = {
	.id = ICBID_SLAVE_MEMNOC_SF,
	.remote = true,
	.width = 16,
};

/* QNS_SNOC_CNOC */
static struct icb_slave slave_qns_snoc_cnoc = {
	.id = ICBID_SLAVE_SNOC_CNOC,
	.remote = true,
	.width = 8,
};

/* QNS_ANOC_SNOC */
static struct icb_slave slave_qns_anoc_snoc = {
	.id = ICBID_SLAVE_ANOC_SNOC,
	.remote = true,
	.width = 16,
};

/* TOPOLOGY ROUTE DECLARATIONS */
static struct icb_pair route_crypto_c0_ebi_hops[] = {
	{ .master = &master_crypto_c0, .slave = &slave_slv_cr_virt_a1noc },
	{ .master = &master_mas_cr_virt_a1noc, .slave = &slave_qns_anoc_snoc },
	{ .master = &master_qnm_anoc_snoc, .slave = &slave_qns_memnoc_sf },
	{ .master = &master_qnm_snoc_sf, .slave = &slave_qns_llcc },
	{ .master = &master_llcc_mc, .slave = &slave_ebi },
};

static struct icb_route route_crypto_c0_ebi = {
	.master = ICBID_MASTER_CRYPTO_CORE0,
	.slave = ICBID_SLAVE_EBI1,
	.num_hops = ARRAY_SIZE(route_crypto_c0_ebi_hops),
	.hops = route_crypto_c0_ebi_hops,
};

static struct icb_pair route_qhm_qup0_ebi_hops[] = {
	{ .master = &master_qhm_qup0, .slave = &slave_qns_anoc_snoc },
	{ .master = &master_qnm_anoc_snoc, .slave = &slave_qns_memnoc_sf },
	{ .master = &master_qnm_snoc_sf, .slave = &slave_qns_llcc },
	{ .master = &master_llcc_mc, .slave = &slave_ebi },
};

static struct icb_route route_qhm_qup0_ebi = {
	.master = ICBID_MASTER_QUP_0,
	.slave = ICBID_SLAVE_EBI1,
	.num_hops = ARRAY_SIZE(route_qhm_qup0_ebi_hops),
	.hops = route_qhm_qup0_ebi_hops,
};

static struct icb_pair route_qup0_core_master_qup0_core_slave_hops[] = {
	{ .master = &master_qup0_core_master, .slave = &slave_qup0_core_slave },
};

static struct icb_route route_qup0_core_master_qup0_core_slave = {
	.master = ICBID_MASTER_QUP_CORE_0,
	.slave = ICBID_SLAVE_QUP_CORE_0,
	.num_hops = ARRAY_SIZE(route_qup0_core_master_qup0_core_slave_hops),
	.hops = route_qup0_core_master_qup0_core_slave_hops,
};

static struct icb_pair route_xm_apps_qhs_qup0_hops[] = {
	{ .master = &master_xm_apps, .slave = &slave_qns_memnoc_snoc },
	{ .master = &master_qnm_memnoc_snoc, .slave = &slave_qns_snoc_cnoc },
	{ .master = &master_qnm_snoc_cnoc, .slave = &slave_qhs_qup0 },
};

static struct icb_route route_xm_apps_qhs_qup0 = {
	.master = ICBID_MASTER_APPSS_PROC,
	.slave = ICBID_SLAVE_QUP_0,
	.num_hops = ARRAY_SIZE(route_xm_apps_qhs_qup0_hops),
	.hops = route_xm_apps_qhs_qup0_hops,
};

/* NODE AND ROUTE LISTS */
static struct icb_clock *icb_clock_list[] = {
	&clock_cnoc_info,
};

static struct icb_route *icb_route_list[] = {
	&route_crypto_c0_ebi,
	&route_qhm_qup0_ebi,
	&route_qup0_core_master_qup0_core_slave,
	&route_xm_apps_qhs_qup0,
};

static struct icb_info info = {
	.num_routes = ARRAY_SIZE(icb_route_list),
	.routes = icb_route_list,
	.num_clocks = ARRAY_SIZE(icb_clock_list),
	.clocks = icb_clock_list,
};

struct icb_info *icbuarb_target_get_info(void)
{
	return &info;
}

bool icbuarb_target_init(struct icb_info *icb_info_ptr)
{
	(void)icb_info_ptr;
	return true;
}
