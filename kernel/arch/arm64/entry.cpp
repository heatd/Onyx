/*
 * Copyright (c) 2022 - 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include <libfdt.h>
#include <stdio.h>

#include <onyx/arm64/mmu.h>
#include <onyx/device_tree.h>
#include <onyx/init.h>
#include <onyx/mm/kasan.h>
#include <onyx/paging.h>
#include <onyx/percpu.h>
#include <onyx/random.h>
#include <onyx/serial.h>
#include <onyx/tty.h>
#include <onyx/vdso.h>
#include <onyx/vm.h>

#include <linux/lockdep.h>

extern char percpu_base;

void time_init();
void riscv_cpu_init();
void plic_init();
extern "C" void arm64_setup_trap_handling();
extern "C" void arm64_init_caches();

static union u {
    char tmpbuf[sizeof(thread_t)] align(8);
    thread_t init_thread;

    u()
    {
    }
} u1;

static void init_early_thread(void)
{
    u1.init_thread.addr_limit = VM_KERNEL_ADDR_LIMIT;
    u1.init_thread.id = 1;
    lockdep_init_task(&u1.init_thread);
    set_current_thread(&u1.init_thread);
}

extern "C" void clear_user_ttbr0(void)
{
    /* We boot with a page table in the lower levels. We should now clear the TTBR0. */
    msr("tcr_el1", mrs("tcr_el1") | TCR_EPD0);
    isb();
    msr("ttbr0_el1", 0);
    isb();
    __native_tlb_invalidate_all();
}

extern "C" void kernel_entry(void *fdt)
{
    write_per_cpu(__cpu_base, (unsigned long) &percpu_base);
    vm_init();
    arm64_setup_trap_handling();

    init_early_thread();
    platform_serial_init();

    device_tree::init(fdt);

    initialize_entropy();

    vm_update_addresses(arch_high_half);

    paging_protect_kernel();
    platform_serial_write("Done MMU protection\n", sizeof("Done MMU protection\n"));

    vm_late_init();
#ifdef CONFIG_KASAN
    kasan_init();
#endif

    clear_user_ttbr0();
    arm64_init_caches();
    device_tree::enumerate();

    smp::set_number_of_cpus(1);
    smp::set_online(0);
}

static void init_arch_vdso()
{
    vdso_init();
}

static void init_arch()
{
    do_init_level_percpu(INIT_LEVEL_CORE_PERCPU_CTOR, 0);
}

INIT_LEVEL_EARLY_CORE_KERNEL_ENTRY(init_arch_vdso);
INIT_LEVEL_EARLY_PLATFORM_ENTRY(init_arch);
