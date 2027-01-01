/*
 * Copyright (c) 2026 - 2027 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef _ONYX_ARM64_PLATFORM_SPINLOCK_H
#define _ONYX_ARM64_PLATFORM_SPINLOCK_H

#include <onyx/arch_spinlock.h>

/* Supposed to be included in spinlock.cpp, hence not inline */
static __noinline void arch_spin_lock_slow_path(arch_spinlock_t *lock,
                                                arch_spinlock_t what_to_insert)
{
    unsigned int tmp, tmp2;
    __asm__ __volatile__("sevl\n\t"
                         "999: wfe\n\t"
                         "998: ldaxr %w[tmp], %[lock]\n\t"
                         "cbnz %w[tmp], 999b\n\t"
                         "stxr %w[tmp2], %w[desired], %[lock]\n\t"
                         "cbnz %w[tmp2], 998b\n\t"
                         : [tmp] "=&r"(tmp), [tmp2] "=&r"(tmp2), [lock] "+Q"(lock->lock)
                         : [desired] "r"(what_to_insert.lock)
                         : "memory");
}
#define arch_spin_lock_slow_path arch_spin_lock_slow_path

#endif
