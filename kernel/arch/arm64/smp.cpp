/*
 * Copyright (c) 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#define pr_fmt(fmt) "arm64/smp: " fmt

#include <stdio.h>

#include <onyx/arm64/smp.h>
#include <onyx/cpu.h>
#include <onyx/device_tree.h>
#include <onyx/init.h>
#include <onyx/smp.h>

static const struct arm64_smp_ops *smp_ops;

struct arm64_cpu
{
    device_tree::node *node;
    unsigned long mpidr_aff;
};

static cul::vector<struct arm64_cpu> cpus;

static int arm64_cpu_probe(device_tree::node *node)
{
    return -EBUSY;
}

#define MPIDR_AFF_MASK 0xff00ffffff

static bool arm64_validate_cpu_node(device_tree::node *cpu)
{
    /* All of these are defined in the arm/cpus.txt schema */
    int len;

    if (cpu->size_cells != 0)
        return false;
    if (cpu->address_cells == 0 || cpu->address_cells > 2)
        return false;

    if (!cpu->get_property("reg", &len) || len != cpu->address_cells * 4)
        return false;
    return true;
}

static unsigned long arm64_get_node_mpidr(device_tree::node *cpu)
{
    unsigned long mpidr_aff = 0;
    int err;

    if (cpu->address_cells == 1)
    {
        u32 lower_half;
        err = cpu->get_property<u32>("reg", &lower_half);
        CHECK(err == 0);
        /* bits 23:0 of the reg cell directly match MPIDR_EL1[23:0] */
        mpidr_aff = lower_half;
    }
    else if (cpu->address_cells == 2)
    {
        u32 halves[2];
        err = cpu->get_property("reg", &halves, 8);
        CHECK(err == 0);
        /* first cell's bits [7:0] match MPIDR_EL1[39:32], second cell's [23:0] match
         * MPIRR_EL1[23:0] */
        mpidr_aff = fdt32_to_cpu(halves[1]) | (((u64) fdt32_to_cpu(halves[0])) << 32);
    }

    return mpidr_aff;
}

static void arm64_cpus_discover(device_tree::node *cpus_node)
{
    unsigned long our_mpidr;
    int len, i;

    for (auto node : cpus_node->children)
    {
        const char *device_type = (const char *) node->get_property("device_type", &len);
        if (!device_type || strcmp(device_type, "cpu"))
            continue;
        if (!arm64_validate_cpu_node(node))
        {
            pr_err("invalid cpu node '%s', ignoring\n", node->name.c_str());
            continue;
        }

        pr_warn("found CPU %s\n", node->name.c_str());
        if (!cpus.push_back(arm64_cpu{node, arm64_get_node_mpidr(node)}))
            panic("failed to list CPU?\n");
    }

    /* We may not be the first CPU on the list; lets fix that up. */
    our_mpidr = mrs("MPIDR_EL1") & MPIDR_AFF_MASK;
    for (i = 0; i < (int) cpus.size(); i++)
    {
        auto &cpu = cpus[i];
        if (cpu.mpidr_aff == our_mpidr)
        {
            if (i != 0)
            {
                pr_info("fixing up BSP to be cpu0 instead of cpu%u\n", i);
                cul::swap(cpus[0], cpu);
            }
            break;
        }
    }

    smp::set_number_of_cpus(cpus.size());
    smp::boot_cpus();
}

void arm64_set_smp_ops(const struct arm64_smp_ops *ops)
{
    /* TODO: this is a bit weird. Currently we only support PSCI. That's fine. However, CPUs can be
     * bootable by many different forms. CPUs register in their device tree that this CPU is
     * bootable by method 'X'. Linux arm64/booting docs specify at least "spin-table". Thus, we
     * can't do with a single CPU booting method. This is ok in the meanwhile. but should be
     * fixed. */
    smp_ops = ops;
    pr_warn("registered '%s' CPU booting method\n", ops->name);
    auto node = device_tree::open_node("/cpus");
    arm64_cpus_discover(node);
}

extern "C" char arm64_secondary_entry[];

namespace smp
{

void boot(unsigned int cpu)
{
    const auto &cpu_info = cpus[cpu];
    unsigned long entry;
    const char *method;
    int err, len;

    method = (const char *) cpu_info.node->get_property("enable-method", &len);
    if (!method)
    {
        pr_err("cpu%d has no enable-method?\n", cpu);
        return;
    }

    if (strcmp(method, smp_ops->name))
    {
        pr_err("unknown enable-method '%s'\n", method);
        return;
    }

    pr_info("booting cpu%u\n", cpu);

    const auto pcpu_base = percpu_init_for_cpu(cpu);
    CHECK(pcpu_base != 0);

    other_cpu_write(cpu_nr, cpu, cpu);
    sched_init_cpu(cpu);
    do_init_level_percpu(INIT_LEVEL_CORE_PERCPU_CTOR, cpu);

    unsigned long *stack = (unsigned long *) get_thread_for_cpu(cpu)->kernel_stack_top;
    stack[-1] = pcpu_base;

    entry = (unsigned long) virtual2phys(&arm64_secondary_entry);
    pr_warn("entry: %lx\n", entry);
    err = smp_ops->boot_cpu(cpu_info.mpidr_aff, entry, (unsigned long) stack);
    if (err)
    {
        pr_err("failed to boot cpu%u: %d\n", cpu, err);
        return;
    }

    hrtime_t start = clocksource_get_time();
    while (!smp::get_online_cpumask().is_cpu_set_atomic(cpu))
    {
        if (start + NS_PER_SEC < clocksource_get_time())
        {
            pr_err("waiting for cpu%u to come online timed out...\n", cpu);
            break;
        }
        cpu_relax();
    }
}

} // namespace smp

extern "C" void arm64_setup_trap_handling(void);
void arm64_secondary_timer_init(void);
void arm64_init_pcpu_gic(void);

void arm64_do_ipi(unsigned int irqn)
{
    if (irqn == 0)
        get_current_thread()->flags |= THREAD_NEEDS_RESCHED;
    else
        smp::cpu_handle_sync_calls();
}

extern "C" void smpboot_main(void)
{
    arm64_setup_trap_handling();
    arm64_init_pcpu_gic();
    arm64_secondary_timer_init();
    sched_enable_pulse();

    cpu_send_resched(0);

    irq_enable();
    smp::set_online(get_cpu_nr());
    sched_transition_to_idle();
}
