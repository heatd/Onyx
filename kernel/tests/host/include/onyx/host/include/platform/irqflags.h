/*
 * Copyright (c) 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef _HOST_PLATFORM_IRQFLAGS_H
#define _HOST_PLATFORM_IRQFLAGS_H

#ifdef __cplusplus
extern "C"
{
#endif
extern unsigned long host_ints_state;
#ifdef __cplusplus
}
#endif

#define HOST_INTS_ENABLED 1

static inline unsigned long arch_save_flags(void)
{
    return host_ints_state;
}

static inline void arch_irq_disable(void)
{
    host_ints_state &= ~HOST_INTS_ENABLED;
}

static inline unsigned long arch_irq_save_and_disable(void)
{
    unsigned long flags = arch_save_flags();
    arch_irq_disable();
    return flags;
}

static inline void arch_irq_enable()
{
    host_ints_state |= HOST_INTS_ENABLED;
}

#define CPU_FLAGS_NO_IRQ (0)

static inline bool arch_irq_is_disabled()
{
    return !(arch_save_flags() & HOST_INTS_ENABLED);
}

static inline void arch_irq_restore(unsigned long flags)
{
    if (flags & HOST_INTS_ENABLED)
        arch_irq_enable();
}

#endif
