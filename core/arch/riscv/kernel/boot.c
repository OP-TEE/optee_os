// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2023 Andes Technology Corporation
 * Copyright 2022-2023,2026 NXP
 */

#include <assert.h>
#include <compiler.h>
#include <config.h>
#include <console.h>
#include <keep.h>
#include <kernel/boot.h>
#include <kernel/cfi.h>
#include <kernel/dt.h>
#include <kernel/hart.h>
#include <kernel/linker.h>
#include <kernel/misc.h>
#include <kernel/panic.h>
#include <kernel/thread.h>
#include <libfdt.h>
#include <mm/core_memprot.h>
#include <mm/core_mmu.h>
#include <mm/page_alloc.h>
#include <mm/tee_mm.h>
#include <mm/tee_pager.h>
#include <platform_config.h>
#include <riscv.h>
#include <rng_support.h>
#include <sbi.h>
#include <sbi_mpxy.h>
#include <stdalign.h>
#include <stdio.h>
#include <string.h>
#include <trace.h>
#include <util.h>

#define PADDR_INVALID               ULONG_MAX

paddr_t start_addr;

/* Physical address of the device tree passed by the firmware, if any */
static unsigned long boot_arg_fdt __nex_bss;

#ifdef CFG_BOOT_SYNC_CPU
/*
 * Array used when booting, to synchronize harts.
 * When 0, the hart has not started.
 * When 1, it has completed boot initialization.
 */
uint32_t sem_cpu_sync[CFG_TEE_CORE_NB_CORE];
#endif

uint32_t hartids[CFG_TEE_CORE_NB_CORE];
size_t hartids_count = CFG_TEE_CORE_NB_CORE;
/*
 * Number of harts taking part in the boot, primary included. Read by
 * wait_secondary in entry.S when CFG_BOOT_SYNC_CPU=y.
 */
uint32_t boot_hart_count = CFG_TEE_CORE_NB_CORE;

#if defined(CFG_DT)
static int mark_tddram_as_reserved(struct dt_descriptor *dt)
{
	return add_res_mem_dt_node(dt, "optee_core", CFG_TDDRAM_START,
				   CFG_TDDRAM_SIZE);
}

static void update_external_dt(void)
{
	struct dt_descriptor *dt = get_external_dt_desc();

	if (!dt || !dt->blob)
		return;

#ifdef CFG_CORE_RESERVED_SHM
	if (mark_static_shm_as_reserved(dt))
		panic("Failed to config non-secure memory");
#endif

	if (mark_tddram_as_reserved(dt))
		panic("Failed to config secure memory");
}
#else /*CFG_DT*/
static void update_external_dt(void)
{
}
#endif /*!CFG_DT*/

#ifdef CFG_RISCV_S_MODE
void boot_start_secondary_cores(void)
{
	uint32_t curr_hartid = thread_get_core_local()->hart_id;
	enum sbi_hsm_hart_state status = 0;
	uint32_t started = 0;
	uint32_t hartid = 0;
	size_t i = 0;
	int rc = 0;

	/* The primary CPU is always indexed by 0 */
	assert(get_core_pos() == 0);

	if (hartids_count > 1 && !sbi_ext_available(SBI_EXT_HSM)) {
		EMSG("SBI HSM extension required to start secondary harts");
		panic();
	}

	for (i = 0; i < hartids_count; i++) {
		hartid = hartids[i];

		if (hartid == curr_hartid)
			continue;

		rc = sbi_hsm_hart_get_status(hartid, &status);
		/*
		 * Skip if the hartid is not an assigned hart
		 * of the trusted domain, or its HSM state is
		 * not stopped.
		 */
		if (rc || status != SBI_HSM_STATE_STOPPED) {
			IMSG("Not starting hart%"PRIu32": HSM status %d, rc %d",
			     hartid, status, rc);
			continue;
		}

		DMSG("Bringing up secondary hart%"PRIu32, hartid);

		rc = sbi_hsm_hart_start(hartid, start_addr, 0 /* unused */);
		if (rc) {
			EMSG("Error starting secondary hart%"PRIu32, hartid);
			panic();
		}
		started++;
	}

	/* Only the harts actually started can reach the boot barrier */
	boot_hart_count = started + 1;
}
#endif

void init_tee_runtime(void)
{
	call_preinitcalls();
	call_early_initcalls();
	call_service_initcalls();

	/* Reinitialize canaries around the stacks with crypto_rng_read(). */
	thread_update_canaries();
}

static bool add_padding_to_pool(vaddr_t va, size_t len, void *ptr __unused)
{
	malloc_add_pool((void *)va, len);
	return true;
}

static void init_primary(void)
{
	vaddr_t va __maybe_unused = 0;

	/*
	 * Mask asynchronous exceptions before switch to the thread vector
	 * as the thread handler requires those to be masked while
	 * executing with the temporary stack. The thread subsystem also
	 * asserts that the foreign interrupts are blocked when using most of
	 * its functions.
	 */
	thread_set_exceptions(THREAD_EXCP_ALL);

	malloc_add_pool(__heap1_start, __heap1_end - __heap1_start);
	IMSG_RAW("\n");
#ifdef CFG_RISCV_SBI
	sbi_print_info();
	/*
	 * tlbi_*() and cache_op_inner(ICACHE_*) reach the other harts of
	 * the domain through the SBI RFENCE extension. Without it, a
	 * multi-hart configuration would run with hart-local invalidation
	 * only and leave stale translations behind.
	 */
	if (CFG_TEE_CORE_NB_CORE > 1 && !sbi_ext_available(SBI_EXT_RFENCE)) {
		EMSG("SBI RFENCE extension required for multi-hart operation");
		panic();
	}
#endif
	if (IS_ENABLED(CFG_DYN_CONFIG)) {
		size_t sz = sizeof(struct thread_core_local) *
			    CFG_TEE_CORE_NB_CORE;
		void *p = boot_mem_alloc(sz, 2 * alignof(void *));

		malloc_add_pool(p, sz);
	}

	core_mmu_save_mem_map();
	core_mmu_init_phys_mem();
	boot_mem_foreach_padding(add_padding_to_pool, NULL);
	va = boot_mem_release_unused();
	if (IS_ENABLED(CFG_DYN_CONFIG))
		page_alloc_init();

	/* Initialize canaries around the stacks */
	thread_init_canaries();
	thread_init_per_cpu();
	cfi_init_hart();
}

/* May be overridden in plat-$(PLATFORM)/main.c */
__weak void plat_primary_init_early(void)
{
}

/* May be overridden in plat-$(PLATFORM)/main.c */
__weak void boot_primary_init_intc(void)
{
}

/*
 * May be overridden in plat-$(PLATFORM)/main.c. An override fills hartids[]
 * and sets hartids_count to the number of valid entries.
 *
 * The default takes every enabled CPU node of the device tree, in order,
 * up to CFG_TEE_CORE_NB_CORE. Which of those harts are ours is settled by
 * the SBI HSM status when they are started.
 */
__weak void boot_primary_init_core_ids(void)
{
#ifdef CFG_DT
	const void *fdt = get_external_dt();
	const char *type = NULL;
	uint32_t hartid = 0;
	int cpu_offset = 0;
	int offset = 0;
	size_t n = 0;

	offset = fdt_path_offset(fdt, "/cpus");
	if (offset < 0)
		panic("Failed to find /cpus node in the device tree");

	fdt_for_each_subnode(cpu_offset, fdt, offset) {
		/*
		 * Only "cpu" nodes describe harts, /cpus also holds
		 * cpu-map and idle-states nodes.
		 */
		type = fdt_getprop(fdt, cpu_offset, "device_type", NULL);
		if (!type || strcmp(type, "cpu"))
			continue;

		if (fdt_get_status(fdt, cpu_offset) == DT_STATUS_DISABLED)
			continue;

		/* The "reg" property is the hart ID, one cell */
		if (fdt_read_uint32(fdt, cpu_offset, "reg", &hartid)) {
			EMSG("CPU node %s: no valid \"reg\" property",
			     fdt_get_name(fdt, cpu_offset, NULL));
			continue;
		}

		if (n == CFG_TEE_CORE_NB_CORE) {
			IMSG("Ignoring hart%"PRIu32": CFG_TEE_CORE_NB_CORE=%u",
			     hartid, CFG_TEE_CORE_NB_CORE);
			continue;
		}

		hartids[n++] = hartid;
	}

	if (!n)
		panic("No enabled CPU node in the device tree");

	if (n < CFG_TEE_CORE_NB_CORE)
		IMSG("%zu hart(s) in device tree, CFG_TEE_CORE_NB_CORE=%u",
		     n, CFG_TEE_CORE_NB_CORE);

	hartids_count = n;
#endif
}

/* May be overridden in plat-$(PLATFORM)/main.c */
__weak void boot_secondary_init_intc(void)
{
}

void boot_init_primary_early(void)
{
	init_primary();
}

void boot_init_primary_late(unsigned long fdt,
			    unsigned long tos_fw_config __unused)
{
	init_external_dt(fdt, CFG_DTB_MAX_SIZE);
	discover_nsec_memory();
	update_external_dt();
	thread_init_threads(CFG_NUM_THREADS);
	thread_init_boot_thread();
	thread_init_thread_core_local(CFG_TEE_CORE_NB_CORE);
}

void __weak boot_init_primary_runtime(void)
{
	size_t pos = get_core_pos();

	/* The primary CPU is always indexed by 0 */
	assert(pos == 0);

	thread_init_primary();
	IMSG("OP-TEE version: %s", core_v_str);
	if (IS_ENABLED(CFG_INSECURE)) {
		IMSG("WARNING: This OP-TEE configuration might be insecure!");
		IMSG("WARNING: Please check https://optee.readthedocs.io/en/latest/architecture/porting_guidelines.html");
	}
	IMSG("Primary CPU0 (hart%"PRIu32") initializing",
	     thread_get_hartid());
#ifdef CFG_CORE_ASLR
	DMSG("Executing at offset %#lx with virtual load address %#"PRIxVA,
	     (unsigned long)boot_mmu_config.map_offset, VCORE_START_VA);
#endif
	/*
	 * The interrupt controller resolves the context of each hart from
	 * the device tree, so the hart list has to be known first.
	 */
	boot_primary_init_core_ids();
	boot_primary_init_intc();
	hart_features_init();
	if (sbi_mpxy_init() && IS_ENABLED(CFG_RPMI_TEE_ABI))
		panic("Primary hart MPXY initialization failed");
	init_tee_runtime();
	boot_mem_release_tmp_alloc();
}

void __weak boot_init_primary_final(void)
{
	call_driver_initcalls();
	call_finalcalls();
	IMSG("Primary CPU0 (hart%"PRIu32") initialized",
	     thread_get_hartid());
}

static void init_secondary_helper(void)
{
	size_t pos = get_core_pos();

	IMSG("Secondary CPU%zu (hart%"PRIu32") initializing",
	     pos, thread_get_hartid());

	/*
	 * Mask asynchronous exceptions before switch to the thread vector
	 * as the thread handler requires those to be masked while
	 * executing with the temporary stack. The thread subsystem also
	 * asserts that the foreign interrupts are blocked when using most of
	 * its functions.
	 */
	thread_set_exceptions(THREAD_EXCP_ALL);

	thread_init_per_cpu();
	cfi_init_hart();
	boot_secondary_init_intc();
	if (sbi_mpxy_init() && IS_ENABLED(CFG_RPMI_TEE_ABI))
		panic("Secondary hart MPXY initialization failed");

	IMSG("Secondary CPU%zu (hart%"PRIu32") initialized",
	     pos, thread_get_hartid());
}

void boot_init_secondary(unsigned long nsec_entry __unused)
{
	init_secondary_helper();
}

/*
 * Called from entry.S with the arguments the firmware passed to _start:
 * a0 is the hart ID and a1 the device tree address, already replaced by
 * CFG_DT_ADDR there when that is defined. The remaining arguments are
 * unused.
 */
void __weak boot_save_args(unsigned long a0 __unused, unsigned long a1,
			   unsigned long a2 __unused, unsigned long a3 __unused,
			   unsigned long a4 __unused)
{
	boot_arg_fdt = a1;
}

#if defined(CFG_CORE_ASLR)
/* May be overridden in plat-$(PLATFORM)/main.c */
__weak unsigned long plat_get_aslr_seed(void)
{
	return 0;
}

#if defined(CFG_DT)
/*
 * Read the seed the firmware left in /secure-chosen/kaslr-seed. The
 * device tree is reached through the physical address the firmware
 * passed, since the MMU is not enabled yet and the external device tree
 * is not mapped.
 */
static unsigned long get_fdt_aslr_seed(void)
{
	void *fdt = (void *)boot_arg_fdt;
	const uint64_t *seed = NULL;
	int offs = 0;
	int len = 0;
	int rc = 0;

	if (!fdt) {
		DMSG("No fdt");
		goto err;
	}

	rc = fdt_check_header(fdt);
	if (rc) {
		DMSG("Bad fdt: %d", rc);
		goto err;
	}

	offs = fdt_path_offset(fdt, "/secure-chosen");
	if (offs < 0) {
		DMSG("Cannot find /secure-chosen");
		goto err;
	}

	seed = fdt_getprop(fdt, offs, "kaslr-seed", &len);
	if (!seed || len != sizeof(*seed)) {
		DMSG("Cannot find valid kaslr-seed");
		goto err;
	}

	return fdt64_to_cpu(fdt64_ld(seed));

err:
	/* Try platform implementation */
	return plat_get_aslr_seed();
}
#else /*!CFG_DT*/
static unsigned long get_fdt_aslr_seed(void)
{
	/* Try platform implementation */
	return plat_get_aslr_seed();
}
#endif /*!CFG_DT*/

__weak unsigned long get_aslr_seed(void)
{
	unsigned long seed = 0;

	/* A hart with Zkr seeds itself, the device tree is the fallback */
	if (IS_ENABLED(CFG_RISCV_ZKR_RNG) && riscv_detect_csr_seed()) {
		if (!hw_get_random_bytes(&seed, sizeof(seed)))
			return seed;
		DMSG("Zkr: Failed to seed ASLR");
	}

	return get_fdt_aslr_seed();
}
#endif /*CFG_CORE_ASLR*/
