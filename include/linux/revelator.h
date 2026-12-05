/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_REVELATOR_H
#define _LINUX_REVELATOR_H

#include <linux/init.h>
#include <linux/types.h>

struct mm_struct;

#define REVELATOR_V1_DATA_TIERS	3
#define REVELATOR_MAX_DATA_TIERS	6

#ifdef CONFIG_REVELATOR
#include <linux/cpumask_types.h>
#include <linux/jump_label.h>
#include <linux/spinlock_types.h>

struct revelator_mm {
	u64 id;
	u64 secret;
	raw_spinlock_t lock;
	/* Cumulative results, indexed by allocation tier (0 is fallback). */
	u64 data[REVELATOR_MAX_DATA_TIERS + 1];
	u64 pt[2];
	/* One published snapshot per window. The lock also protects its readers. */
	u64 published[REVELATOR_V1_DATA_TIERS + 1];
	u64 sequence;
	cpumask_t bound_harts;
	unsigned int in_window;
};

DECLARE_STATIC_KEY_FALSE(revelator_placement);

void __init revelator_init(void);
void revelator_init_mm(struct mm_struct *mm);
bool __init revelator_uses_v1_tiers(void);
unsigned int __revelator_candidates(struct mm_struct *mm, unsigned long addr,
				    bool table, unsigned long pfns[REVELATOR_MAX_DATA_TIERS]);

static inline unsigned int revelator_candidates(struct mm_struct *mm,
						unsigned long addr, bool table,
						unsigned long pfns[REVELATOR_MAX_DATA_TIERS])
{
	if (static_branch_unlikely(&revelator_placement))
		return __revelator_candidates(mm, addr, table, pfns);
	return 0;
}

/* Call once for each successful allocation attempted with candidates. */
void revelator_account(struct mm_struct *mm, unsigned long addr, bool table,
		       unsigned int tier, unsigned long pfn);

/* Call only after the page from a placement attempt is published. */
void revelator_record_install(struct mm_struct *mm, unsigned long addr,
			      bool table, unsigned long pfn);

#else /* CONFIG_REVELATOR */
static inline void revelator_init(void) { }
static inline void revelator_init_mm(struct mm_struct *mm) { }

static inline unsigned int revelator_candidates(struct mm_struct *mm,
						unsigned long addr, bool table,
						unsigned long pfns[REVELATOR_MAX_DATA_TIERS])
{
	return 0;
}

static inline void revelator_account(struct mm_struct *mm, unsigned long addr,
				     bool table, unsigned int tier, unsigned long pfn)
{
}

static inline void revelator_record_install(struct mm_struct *mm,
		unsigned long addr, bool table, unsigned long pfn)
{
}
#endif /* CONFIG_REVELATOR */

#endif /* _LINUX_REVELATOR_H */
