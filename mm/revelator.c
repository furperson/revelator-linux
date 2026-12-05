// SPDX-License-Identifier: GPL-2.0-only
#include <linux/atomic.h>
#include <linux/kstrtox.h>
#include <linux/memblock.h>
#include <linux/mm.h>
#include <linux/random.h>
#include <linux/revelator.h>
#include <linux/string.h>

#include <asm/csr.h>
#include <asm/revelator.h>

#define CREATE_TRACE_POINTS
#include <trace/events/revelator.h>

#include "revelator_hash.h"

DEFINE_STATIC_KEY_FALSE(revelator_placement);

#define REVELATOR_WINDOW	64

static atomic64_t revelator_next_id = ATOMIC64_INIT(0);
static bool revelator_place_tables __ro_after_init;
static unsigned int revelator_data_tiers __ro_after_init = REVELATOR_V1_DATA_TIERS;

static enum {
	REVELATOR_OFF,
	REVELATOR_DATA,
	REVELATOR_DATA_PT,
} revelator_mode __initdata;

static int __init revelator_parse_mode(char *mode)
{
	if (!mode)
		return -EINVAL;
	if (!strcmp(mode, "off"))
		revelator_mode = REVELATOR_OFF;
	else if (!strcmp(mode, "data"))
		revelator_mode = REVELATOR_DATA;
	else if (!strcmp(mode, "data+pt"))
		revelator_mode = REVELATOR_DATA_PT;
	else
		return -EINVAL;
	return 0;
}
early_param("revelator", revelator_parse_mode);

static int __init revelator_parse_nr(char *value)
{
	unsigned int nr;

	if (!value || kstrtouint(value, 10, &nr) ||
	    !nr || nr > REVELATOR_MAX_DATA_TIERS) {
		revelator_data_tiers = 0;
		return -EINVAL;
	}
	revelator_data_tiers = nr;
	return 0;
}
early_param("revelator.nr", revelator_parse_nr);

bool __init revelator_uses_v1_tiers(void)
{
	return revelator_data_tiers == REVELATOR_V1_DATA_TIERS;
}

static bool __init revelator_check_ram(void)
{
	phys_addr_t end = REVELATOR_RAM_BASE;
	struct memblock_region *region;
	int ram_nid = NUMA_NO_NODE;

	/* Reserved ranges (including DT no-map ranges) may split the bank. */
	for_each_mem_region(region) {
		if (region->base != end || region->size > REVELATOR_RAM_END - end ||
		    region->flags & (MEMBLOCK_HOTPLUG | MEMBLOCK_DRIVER_MANAGED))
			return false;
		end += region->size;

		if (!memblock_is_nomap(region)) {
			int nid = memblock_get_region_node(region);

			if (nid == NUMA_NO_NODE ||
			    (ram_nid != NUMA_NO_NODE && ram_nid != nid))
				return false;
			ram_nid = nid;
		}
	}

	return end == REVELATOR_RAM_END && ram_nid != NUMA_NO_NODE;
}

void __init revelator_init(void)
{
	if (revelator_mode == REVELATOR_OFF)
		return;
	if (!revelator_data_tiers) {
		pr_warn("Revelator: placement disabled: revelator.nr must be 1..%u\n",
			REVELATOR_MAX_DATA_TIERS);
		revelator_mode = REVELATOR_OFF;
		return;
	}
	if (PAGE_SHIFT != REVELATOR_PAGE_SHIFT || satp_mode != SATP_MODE_48 ||
	    !revelator_check_ram()) {
		pr_warn("Revelator: placement disabled: requires Sv48, 4 KiB pages and single-node RAM [0x80000000, 0x100000000)\n");
		revelator_mode = REVELATOR_OFF;
	}
}

static int __init revelator_enable(void)
{
	if (revelator_mode == REVELATOR_OFF)
		return 0;

	revelator_place_tables = revelator_mode == REVELATOR_DATA_PT;
	static_branch_enable(&revelator_placement);
	pr_info("Revelator: %s placement enabled (N=%u)\n",
		revelator_place_tables ? "data+pt" : "data", revelator_data_tiers);
	return 0;
}
early_initcall(revelator_enable);

void revelator_init_mm(struct mm_struct *mm)
{
	struct revelator_mm *state = &mm->revelator;

	/* dup_mm() copies the parent's mm before we initialize the new one. */
	state->id = 0;
	state->secret = 0;
	if (!static_branch_unlikely(&revelator_placement) || !rng_is_initialized())
		return;

	raw_spin_lock_init(&state->lock);
	memset(state->data, 0, sizeof(state->data));
	memset(state->pt, 0, sizeof(state->pt));
	memset(state->published, 0, sizeof(state->published));
	state->sequence = 0;
	cpumask_clear(&state->bound_harts);
	state->in_window = 0;
	state->secret = get_random_u64();
	state->id = atomic64_inc_return_relaxed(&revelator_next_id);
}

unsigned int __revelator_candidates(struct mm_struct *mm, unsigned long addr,
				    bool table, unsigned long pfns[REVELATOR_MAX_DATA_TIERS])
{
	struct revelator_mm *state = &mm->revelator;
	unsigned int nr = table ? 1 : revelator_data_tiers;
	u64 base;

	if (!state->id || (table && !revelator_place_tables))
		return 0;

	base = revelator_hash_base(revelator_key(addr, table), state->id,
				   state->secret);
	for (unsigned int i = 0; i < nr; i++)
		pfns[i] = revelator_pfn(revelator_hash_seed(base, i + 1));
	return nr;
}

void revelator_account(struct mm_struct *mm, unsigned long addr, bool table,
		       unsigned int tier, unsigned long pfn)
{
	struct revelator_mm *state = &mm->revelator;
	unsigned long flags;
	u64 count;

	raw_spin_lock_irqsave(&state->lock, flags);
	if (table) {
		count = ++state->pt[tier];
	} else {
		count = ++state->data[tier];
		if (riscv_revelator_enabled() &&
		    ++state->in_window == REVELATOR_WINDOW) {
			memcpy(state->published, state->data, sizeof(state->published));
			state->sequence++;
			state->in_window = 0;
			riscv_revelator_publish(mm);
		}
	}
	raw_spin_unlock_irqrestore(&state->lock, flags);

	trace_revelator_alloc(state->id, revelator_vpn(addr), table, tier, pfn, count);
}

void revelator_record_install(struct mm_struct *mm, unsigned long addr,
			      bool table, unsigned long pfn)
{
	trace_revelator_install(mm->revelator.id, revelator_key(addr, table),
				table, pfn);
}

#ifdef CONFIG_REVELATOR_KUNIT_TEST
#include <kunit/test.h>

static void revelator_profile_candidates(struct kunit *test)
{
	const unsigned long va = 1UL << 40;
	unsigned long data[REVELATOR_MAX_DATA_TIERS] = {};
	unsigned long pt[REVELATOR_MAX_DATA_TIERS] = {};
	struct mm_struct *mm = kunit_kzalloc(test, sizeof(*mm), GFP_KERNEL);
	unsigned int nr, tables;

	KUNIT_ASSERT_NOT_NULL(test, mm);
	/* Public vector context, never an operating address space. */
	mm->revelator.id = 1;
	mm->revelator.secret = 2;
	nr = revelator_candidates(mm, va, false, data);
	tables = revelator_candidates(mm, va, true, pt);
	KUNIT_ASSERT_LE(test, nr, (unsigned int)ARRAY_SIZE(data));
	KUNIT_ASSERT_LE(test, tables, 1U);
	for (unsigned int i = 0; i < nr; i++) {
		KUNIT_EXPECT_GE(test, data[i], (unsigned long)REVELATOR_PFN_BASE);
		KUNIT_EXPECT_LT(test, data[i],
			       (unsigned long)(REVELATOR_PFN_BASE + REVELATOR_PFN_COUNT));
	}
	for (unsigned int i = nr; i < ARRAY_SIZE(data); i++)
		KUNIT_EXPECT_EQ(test, data[i], 0UL);
	if (tables)
		KUNIT_EXPECT_EQ(test, pt[0], 0xc7ffbUL);
	for (unsigned int i = 1; i < ARRAY_SIZE(pt); i++)
		KUNIT_EXPECT_EQ(test, pt[i], 0UL);
	kunit_info(test, "REVELATOR_PROFILE nr=%u tables=%u\n", nr, tables);
}

static struct kunit_case revelator_profile_cases[] = {
	KUNIT_CASE(revelator_profile_candidates),
	{}
};

static struct kunit_suite revelator_profile_suite = {
	.name = "revelator_profile",
	.test_cases = revelator_profile_cases,
};
kunit_test_suite(revelator_profile_suite);
#endif
