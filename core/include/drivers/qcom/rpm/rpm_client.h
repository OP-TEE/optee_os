/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
 */

#ifndef __QCOM_RPM_CLIENT_H__
#define __QCOM_RPM_CLIENT_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <tee_api_types.h>

#define QCOM_RPM_FOURCC(a, b, c, d) \
	((uint32_t)(a) | ((uint32_t)(b) << 8) | \
	 ((uint32_t)(c) << 16) | ((uint32_t)(d) << 24))

/*
 * Regulator request KVP keys:
 * swen: software enable; lsmd: LDO software mode; pcen: pin control enable;
 * pcmd: pin control mode; uv: voltage in uV; ma: current in mA;
 * hr: voltage headroom in uV; bypa: bypass allowed; corn: corner-level request.
 */
#define QCOM_RPM_KEY_SWEN	QCOM_RPM_FOURCC('s', 'w', 'e', 'n')
#define QCOM_RPM_KEY_LSMD	QCOM_RPM_FOURCC('l', 's', 'm', 'd')
#define QCOM_RPM_KEY_PCEN	QCOM_RPM_FOURCC('p', 'c', 'e', 'n')
#define QCOM_RPM_KEY_PCMD	QCOM_RPM_FOURCC('p', 'c', 'm', 'd')
#define QCOM_RPM_KEY_UV		QCOM_RPM_FOURCC('u', 'v', '\0', '\0')
#define QCOM_RPM_KEY_MA		QCOM_RPM_FOURCC('m', 'a', '\0', '\0')
#define QCOM_RPM_KEY_HR		QCOM_RPM_FOURCC('h', 'r', '\0', '\0')
#define QCOM_RPM_KEY_BYPA	QCOM_RPM_FOURCC('b', 'y', 'p', 'a')
#define QCOM_RPM_KEY_CORN	QCOM_RPM_FOURCC('c', 'o', 'r', 'n')

enum qcom_rpm_set {
	QCOM_RPM_ACTIVE_SET = 0,
	QCOM_RPM_SLEEP_SET = 1,
	QCOM_RPM_NUM_SETS = 2,
};

enum qcom_rpm_resource_type {
	QCOM_RPM_TEST_REQ = QCOM_RPM_FOURCC('t', 'e', 's', 't'),
	QCOM_RPM_CLOCK_0_REQ = QCOM_RPM_FOURCC('c', 'l', 'k', '0'),
	QCOM_RPM_CLOCK_1_REQ = QCOM_RPM_FOURCC('c', 'l', 'k', '1'),
	QCOM_RPM_CLOCK_2_REQ = QCOM_RPM_FOURCC('c', 'l', 'k', '2'),
	QCOM_RPM_BUS_SLAVE_REQ = QCOM_RPM_FOURCC('b', 's', 'l', 'v'),
	QCOM_RPM_BUS_MASTER_REQ = QCOM_RPM_FOURCC('b', 'm', 'a', 's'),
	QCOM_RPM_BUS_SPDM_CLK_REQ = QCOM_RPM_FOURCC('b', 's', 'p', 'c'),
	QCOM_RPM_RWCX_REQ = QCOM_RPM_FOURCC('r', 'w', 'c', 'x'),
	QCOM_RPM_SMPS_A_REQ = QCOM_RPM_FOURCC('s', 'm', 'p', 'a'),
	QCOM_RPM_LDO_A_REQ = QCOM_RPM_FOURCC('l', 'd', 'o', 'a'),
	QCOM_RPM_NCP_A_REQ = QCOM_RPM_FOURCC('n', 'c', 'p', 'a'),
	QCOM_RPM_VS_A_REQ = QCOM_RPM_FOURCC('v', 's', 'a', '\0'),
	QCOM_RPM_CLK_BUFFER_A_REQ = QCOM_RPM_FOURCC('c', 'l', 'k', 'a'),
	QCOM_RPM_SMPS_B_REQ = QCOM_RPM_FOURCC('s', 'm', 'p', 'b'),
	QCOM_RPM_LDO_B_REQ = QCOM_RPM_FOURCC('l', 'd', 'o', 'b'),
	QCOM_RPM_NCP_B_REQ = QCOM_RPM_FOURCC('n', 'c', 'p', 'b'),
	QCOM_RPM_VS_B_REQ = QCOM_RPM_FOURCC('v', 's', 'b', '\0'),
	QCOM_RPM_CLK_BUFFER_B_REQ = QCOM_RPM_FOURCC('c', 'l', 'k', 'b'),
	QCOM_RPM_OCMEM_POWER_REQ = QCOM_RPM_FOURCC('o', 'c', 'm', 'p'),
};

#define QCOM_RPM_KEY_VLVL	QCOM_RPM_FOURCC('v', 'l', 'v', 'l')
#define QCOM_RPM_KEY_KHZ	QCOM_RPM_FOURCC('K', 'H', 'z', '\0')

struct qcom_rpm_kvp {
	uint32_t key;
	const void *data;
	size_t len;
};

struct qcom_rpm_transport {
	TEE_Result (*open)(void);
	TEE_Result (*tx)(const void *buf, size_t len);
	TEE_Result (*poll)(void);
	bool (*is_ready)(void);
};

TEE_Result qcom_rpm_set_transport(const struct qcom_rpm_transport *transport);

TEE_Result qcom_rpm_post_request(enum qcom_rpm_set set, uint32_t resource,
				 uint32_t id, const struct qcom_rpm_kvp *kvps,
				 size_t num_kvps, uint32_t *msg_id);
TEE_Result qcom_rpm_force_sync(enum qcom_rpm_set set, uint32_t *last_msg_id);
TEE_Result qcom_rpm_send_kvp_buffer(enum qcom_rpm_set set, uint32_t resource,
				    uint32_t id, const void *kvp_buf,
				    size_t kvp_len, uint32_t *msg_id);
TEE_Result qcom_rpm_barrier(uint32_t msg_id, uint32_t timeout_us);
TEE_Result qcom_rpm_rx_callback(const void *buf, size_t len);

#endif /* __QCOM_RPM_CLIENT_H__ */
