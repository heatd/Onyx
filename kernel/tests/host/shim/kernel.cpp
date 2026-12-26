/*
 * Copyright (c) 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

/* Bare-bones shims for basic unit testing of kernel components */

#include <stdarg.h>
#include <stdio.h>

#include <onyx/cpu.h>
#include <onyx/irq.h>
#include <onyx/irqflags.h>
#include <onyx/preempt.h>
#include <onyx/sysfs.h>
#include <onyx/vm.h>

#include <host/bridge.h>

extern "C" void __sanitizer_print_stack_trace(void);
extern "C" int __llvm_profile_write_file(void) __attribute__((weak));
extern "C" void __asan_poison_memory_region(void const volatile *addr, size_t size);
extern "C" void __asan_unpoison_memory_region(void const volatile *addr, size_t size);

unsigned long preemption_counter;
extern "C" unsigned long host_ints_state = HOST_INTS_ENABLED;
unsigned int cpu_nr = 0;

void sched_handle_preempt(bool may_softirq)
{
}

int printk(const char *fmt, ...)
{
    va_list ap;
    int ret;

    va_start(ap, fmt);
    ret = vprintf(fmt, ap);
    va_end(ap);
    return ret;
}

void __spin_lock(struct spinlock *lock)
{
    if (lock->lock.lock)
        panic("recursive locking of spinlock?");
    lock->lock.lock = 1;
}

void __spin_unlock(struct spinlock *lock)
{
    if (!lock->lock.lock)
        panic("spinlock not held?");
    lock->lock.lock = 0;
}

void panic(const char *msg, ...)
{
    va_list va;
    va_start(va, msg);
    dprintf(2, "panic: ");
    vdprintf(2, msg, va);
    va_end(va);
    __sanitizer_print_stack_trace();
    if (__llvm_profile_write_file)
        __llvm_profile_write_file();
    abort();
}

extern "C" void __assert_fail(const char *expr, const char *file, int line, const char *func)
{
    host_test_fail(file, line, "CHECK failed: %s (in %s)", expr, func);
    dprintf(2, "%s:%d: %s: CHECK failed: %s\n", file, line, func, expr);
    __sanitizer_print_stack_trace();
    if (__llvm_profile_write_file)
        __llvm_profile_write_file();
    abort();
}

bool host_quiet_printk = false;

extern "C" void generic_warn(const char *file, int line)
{
    if (!host_quiet_printk)
    {
        dprintf(2, "WARNING: at %s:%d\n", file, line);
        __sanitizer_print_stack_trace();
    }
    host_test_fail(file, line, "WARN_ON() triggered");
}

/**
 * @brief Creates a mapping of MMIO memory.
 * Note: This function does not add any implicit caching behaviour by default.
 *
 * @param phys The start of the physical range.
 * @param size The size of the physical range.
 * @param flags Permissions on the new region.
 * @return A pointer to the new mapping, or NULL with errno set on error.
 */
void *mmiomap(void *phys, size_t size, size_t flags)
{
    panic("mmiomap called");
    errno = EIO;
    return NULL;
}

void mmiounmap(void *virt, size_t size)
{
    panic("mmiounmap called");
}

int install_irq(unsigned int irq, irq_t handler, struct device *device, unsigned int flags,
                void *cookie)
{
    panic("install_irq called");
    return -EIO;
}

int printk_loglvl_generic(const char *format, va_list *va, const char *msg, ...)
{
    va_list ap;
    int ret;

    va_start(ap, msg);
    ret = vprintf(format, ap);
    va_end(ap);
    return ret + vprintf(msg, *va);
}

int sysfs_object_init(const char *name, struct sysfs_object *obj)
{
    return 0;
}

void sysfs_add(struct sysfs_object *obj, struct sysfs_object *parent)
{
}

int sysfs_init_and_add(const char *name, struct sysfs_object *obj, struct sysfs_object *parent)
{
    return 0;
}
