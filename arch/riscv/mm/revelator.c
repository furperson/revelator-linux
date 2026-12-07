// SPDX-License-Identifier: GPL-2.0-only
#include <linux/cpuhotplug.h>
#include <linux/init.h>
#include <linux/irqflags.h>
#include <linux/irq_work.h>
#include <linux/mm_types.h>
#include <linux/of.h>
#include <linux/percpu.h>
#include <linux/revelator.h>
#include <linux/smp.h>

#include <asm/asm-extable.h>
#include <asm/csr.h>
#include <asm/revelator.h>

#define REVELATOR_ABI_VERSION	1
#define CSR_REVELATOR_CONTROL	0x5c0
#define CSR_REVELATOR_MM_ID	0x5c1
#define CSR_REVELATOR_SECRET	0x5c2
#define CSR_REVELATOR_SATP	0x5c3
#define CSR_REVELATOR_TIER1	0x5c4
#define CSR_REVELATOR_TIER2	0x5c5
#define CSR_REVELATOR_TIER3	0x5c6
#define CSR_REVELATOR_FALLBACK	0x5c7

#define REVELATOR_DISABLE	0
#define REVELATOR_BIND		1
#define REVELATOR_REFRESH	2

DEFINE_STATIC_KEY_FALSE(riscv_revelator_csr);

struct revelator_hart {
	bool available;
	/* The current (or lazy) active_mm reference covers this binding. */
	struct mm_struct *mm;
	u64 sent_sequence;
};

static DEFINE_PER_CPU(struct revelator_hart, revelator_hart);

static void revelator_refresh_irq(struct irq_work *work);
static DEFINE_PER_CPU(struct irq_work, revelator_refresh_work) =
	IRQ_WORK_INIT_HARD(revelator_refresh_irq);

static inline unsigned long revelator_read_version(void)
{
	unsigned long version = 0;

	/* A malformed DT or a different hart may not implement this CSR. */
	asm volatile("1: csrr %0, " __stringify(CSR_REVELATOR_CONTROL) "\n"
		     "2:\n"
		     _ASM_EXTABLE(1b, 2b)
		     : "+r" (version) : : "memory");
	return version;
}

static void revelator_write_counts(const struct revelator_mm *state)
{
	lockdep_assert_held(&state->lock);
	csr_write(CSR_REVELATOR_TIER1, state->published[1]);
	csr_write(CSR_REVELATOR_TIER2, state->published[2]);
	csr_write(CSR_REVELATOR_TIER3, state->published[3]);
	csr_write(CSR_REVELATOR_FALLBACK, state->published[0]);
}

void riscv_revelator_disable(void)
{
	struct revelator_hart *hart = this_cpu_ptr(&revelator_hart);
	struct mm_struct *mm = hart->mm;

	lockdep_assert_irqs_disabled();
	if (!hart->available)
		return;

	csr_write(CSR_REVELATOR_CONTROL, REVELATOR_DISABLE);
	if (mm) {
		struct revelator_mm *state = &mm->revelator;

		raw_spin_lock(&state->lock);
		cpumask_clear_cpu(smp_processor_id(), &state->bound_harts);
		hart->mm = NULL;
		raw_spin_unlock(&state->lock);
	}
}

void riscv_revelator_bind(struct mm_struct *mm)
{
	struct revelator_hart *hart = this_cpu_ptr(&revelator_hart);
	struct revelator_mm *state = &mm->revelator;

	lockdep_assert_irqs_disabled();
	if (!hart->available || !state->id)
		return;

	/* IRQs are still disabled across the satp change and the whole commit. */
	raw_spin_lock(&state->lock);
	csr_write(CSR_REVELATOR_MM_ID, state->id);
	csr_write(CSR_REVELATOR_SECRET, state->secret);
	csr_write(CSR_REVELATOR_SATP, csr_read(CSR_SATP));
	revelator_write_counts(state);
	csr_write(CSR_REVELATOR_CONTROL, REVELATOR_BIND);
	hart->mm = mm;
	hart->sent_sequence = state->sequence;
	cpumask_set_cpu(smp_processor_id(), &state->bound_harts);
	raw_spin_unlock(&state->lock);
}

static void revelator_refresh_hart(struct revelator_hart *hart,
				   const struct revelator_mm *state)
{
	lockdep_assert_held(&state->lock);
	if (hart->sent_sequence == state->sequence)
		return;

	revelator_write_counts(state);
	csr_write(CSR_REVELATOR_CONTROL, REVELATOR_REFRESH);
	hart->sent_sequence = state->sequence;
}

static void revelator_refresh_irq(struct irq_work *work)
{
	struct revelator_hart *hart = this_cpu_ptr(&revelator_hart);
	struct mm_struct *mm = hart->mm;
	struct revelator_mm *state;

	lockdep_assert_irqs_disabled();
	/*
	 * Work is per CPU, not per mm. If a switch raced with the notification,
	 * the old mm is no longer accessible here; bind already loaded the new
	 * mm's latest snapshot.
	 */
	if (!mm)
		return;
	state = &mm->revelator;
	raw_spin_lock(&state->lock);
	revelator_refresh_hart(hart, state);
	raw_spin_unlock(&state->lock);
}

void riscv_revelator_publish(struct mm_struct *mm)
{
	struct revelator_mm *state = &mm->revelator;
	unsigned int cpu, local = smp_processor_id();

	lockdep_assert_held(&state->lock);
	lockdep_assert_irqs_disabled();
	/* The binding mask is not the ASID/TLB residency mask. */
	for_each_cpu(cpu, &state->bound_harts) {
		if (cpu == local)
			revelator_refresh_hart(this_cpu_ptr(&revelator_hart), state);
		else
			irq_work_queue_on(per_cpu_ptr(&revelator_refresh_work, cpu), cpu);
	}
}

static int revelator_cpu_online(unsigned int cpu)
{
	struct revelator_hart *hart = per_cpu_ptr(&revelator_hart, cpu);
	unsigned long flags;

	local_irq_save(flags);
	hart->available = revelator_read_version() == REVELATOR_ABI_VERSION;
	riscv_revelator_disable();
	local_irq_restore(flags);
	return 0;
}

static int revelator_cpu_offline(unsigned int cpu)
{
	struct revelator_hart *hart = per_cpu_ptr(&revelator_hart, cpu);
	unsigned long flags;

	local_irq_save(flags);
	riscv_revelator_disable();
	hart->available = false;
	local_irq_restore(flags);
	return 0;
}

static int __init riscv_revelator_init(void)
{
	struct device_node *root;
	u32 version;
	int ret;

	if (!static_branch_unlikely(&revelator_placement))
		return 0;

	root = of_find_node_by_path("/");
	if (!root)
		return 0;
	ret = of_property_read_variable_u32_array(root, "revelator,abi-version",
						  &version, 1, 1);
	of_node_put(root);
	if (ret != 1 || version != REVELATOR_ABI_VERSION)
		return 0;
	if (!revelator_uses_v1_tiers()) {
		pr_warn("Revelator: ABI v1 requires N=%u; placement only\n",
			REVELATOR_V1_DATA_TIERS);
		return 0;
	}

	/* Trap handling is installed; probe on each hart before using the ABI. */
	ret = cpuhp_setup_state(CPUHP_AP_ONLINE_DYN, "riscv/revelator:online",
			       revelator_cpu_online, revelator_cpu_offline);
	if (ret < 0)
		return ret;

	static_branch_enable(&riscv_revelator_csr);
	return 0;
}
arch_initcall(riscv_revelator_init);
