/*
 * Copyright (c) 2022 - 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#ifndef _ONYX_ARM64_PERCPU_H
#define _ONYX_ARM64_PERCPU_H

#include <stdint.h>

#include <onyx/compiler.h>

static inline unsigned long arm64_get_tpidr()
{
    unsigned long thread_pointer = 0;
    __asm__ __volatile__("mrs %0, tpidr_el1" : "=r"(thread_pointer));
    return thread_pointer;
}

/* ARM64 has no atomic pcpu accesses. This significantly holds us back (all of the operations below
 * need to be atomic). Because of this, every percpu operation needs to start and end with interrupt
 * disabling. There are alternatives:
 * 1) just disabling preemption is a little larger, but incompatible atm; has the major advantage of
 *    not requiring IRQ disabling.
 * 2) almost-brand-new Linux has a pcpu scheme where preemption can patch the used registers. This
 * is of course a lot more complex, but is a very good option in the future.
 *
 * Until then, do the awful thing and just disable interrupts around percpu accesses. This also (for
 * the moment) saves us from needing LL/SC loops for add/sub operations. But admittedly it's flimsy,
 * and this idea breaks down as soon as NMI support is added. Alas, one thing at a time.
 */
static inline unsigned long arm64_percpu_begin()
{
    unsigned long daif;
    __asm__ __volatile__("mrs %0, daif; msr daifset, #3" : "=r"(daif)::"memory");
    return daif;
}

static inline void arm64_percpu_end(unsigned long daif)
{
    __asm__ __volatile__("msr daif, %0" ::"r"(daif) : "memory");
}

#define __arm64_get_per_cpu(var, type)                                     \
    ({                                                                     \
        unsigned long __daif = arm64_percpu_begin();                       \
        type __v = *(type *) (arm64_get_tpidr() + (unsigned long) &(var)); \
        arm64_percpu_end(__daif);                                          \
        __v;                                                               \
    })

#define get_per_cpu(var)         __arm64_get_per_cpu(var, __typeof__(var))
#define get_per_cpu_no_cast(var) __arm64_get_per_cpu(var, unsigned long)

#define write_per_cpu_generic(var, val, type)                                \
    ({                                                                       \
        type __new = (type) (unsigned long) (val);                           \
        unsigned long __daif = arm64_percpu_begin();                         \
        type *__ptr = (type *) (arm64_get_tpidr() + (unsigned long) &(var)); \
        __atomic_store_n(__ptr, __new, __ATOMIC_RELAXED);                    \
        arm64_percpu_end(__daif);                                            \
    })

#define write_per_cpu_1(var, val) write_per_cpu_generic(var, val, uint8_t)
#define write_per_cpu_2(var, val) write_per_cpu_generic(var, val, uint16_t)
#define write_per_cpu_4(var, val) write_per_cpu_generic(var, val, uint32_t)
#define write_per_cpu_8(var, val) write_per_cpu_generic(var, val, uint64_t)

#define add_per_cpu_generic(var, val, type)                                  \
    ({                                                                       \
        type __inc = (type) (unsigned long) (val);                           \
        unsigned long __daif = arm64_percpu_begin();                         \
        type *__ptr = (type *) (arm64_get_tpidr() + (unsigned long) &(var)); \
        __atomic_store_n(__ptr, (type) (*__ptr + __inc), __ATOMIC_RELAXED);  \
        arm64_percpu_end(__daif);                                            \
    })

#define add_per_cpu_1(var, val) add_per_cpu_generic(var, val, uint8_t)
#define add_per_cpu_2(var, val) add_per_cpu_generic(var, val, uint16_t)
#define add_per_cpu_4(var, val) add_per_cpu_generic(var, val, uint32_t)
#define add_per_cpu_8(var, val) add_per_cpu_generic(var, val, uint64_t)

#endif
