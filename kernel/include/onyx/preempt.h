/*
 * Copyright (c) 2016 - 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef _ONYX_PREEMPT_H
#define _ONYX_PREEMPT_H

#include <onyx/compiler.h>
#include <onyx/irqflags.h>
#include <onyx/percpu.h>
#include <onyx/thread_info.h>

#include <linux/irqflags_lockdep.h>

#if __has_include(<platform/thread.h>)
#include <platform/thread.h>
#endif

__BEGIN_CDECLS

// clang-format off
#ifndef _THIS_IP_
#define _THIS_IP_  ({ __label__ __here; __here: (unsigned long)&&__here; })
#endif
// clang-format on

void sched_enable_pulse();

void sched_handle_preempt(bool may_softirq);

#ifdef CONFIG_PREEMPT_COUNT_IN_THREAD

static struct thread_info *current_thread_info(void)
{
    return (struct thread_info *) get_current_thread();
}

static inline unsigned long preempt_count(void)
{
    return current_thread_info()->preempt_count;
}

static inline void preempt_count_dec(void)
{
    COMPILER_BARRIER();
    current_thread_info()->preempt_count--;
}

static inline void preempt_count_inc(void)
{
    current_thread_info()->preempt_count++;
    COMPILER_BARRIER();
}

static inline bool preempt_count_dec_test(void)
{
    COMPILER_BARRIER();
    bool zero = (--current_thread_info()->preempt_count == 0);
    return zero;
}
#else
extern unsigned long preemption_counter;
static __always_inline unsigned long preempt_count(void)
{
    return get_per_cpu(preemption_counter);
}

static __always_inline void preempt_count_dec(void)
{
    dec_per_cpu(preemption_counter);
}

static __always_inline void preempt_count_inc(void)
{
    inc_per_cpu(preemption_counter);
}

static __always_inline bool preempt_count_dec_test(void)
{
    return dec_and_test_pcpu(preemption_counter);
}
#endif

static __always_inline bool sched_is_preemption_disabled()
{
    return preempt_count() > 0;
}

static __always_inline unsigned long sched_get_preempt_counter()
{
    return preempt_count();
}

static __always_inline void __sched_enable_preempt()
{
    unsigned long flags;

    (void) flags;
    preempt_count_dec();
#ifdef CONFIG_LOCKDEP
    if (preempt_count() == 0)
    {
        flags = irq_save_and_disable();
        lockdep_softirqs_on(_THIS_IP_);
        irq_restore(flags);
    }
#endif
}

static __always_inline void sched_enable_preempt_no_softirq()
{
    __sched_enable_preempt();
}

static __always_inline void sched_enable_preempt()
{
    // If preemption is enabled, try to do various tasks
    // softirq, rescheduling, etc
    unsigned long flags;

    (void) flags;
    bool zero = preempt_count_dec_test();
    if (unlikely(zero))
    {
#ifdef CONFIG_LOCKDEP
        flags = irq_save_and_disable();
        lockdep_softirqs_on(_THIS_IP_);
        irq_restore(flags);
#endif
        if (likely(!irq_is_disabled()))
            sched_handle_preempt(true);
    }
}

static __always_inline void sched_disable_preempt()
{
    unsigned long flags;

    (void) flags;
    preempt_count_inc();
#ifdef CONFIG_LOCKDEP
    if (preempt_count() == 1)
    {
        flags = irq_save_and_disable();
        lockdep_softirqs_off(_THIS_IP_);
        irq_restore(flags);
    }
#endif
}

__END_CDECLS

#endif
