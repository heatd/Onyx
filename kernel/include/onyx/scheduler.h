/*
 * Copyright (c) 2016 - 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef _ONYX_SCHEDULER_H
#define _ONYX_SCHEDULER_H

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>

#include <onyx/assert.h>
#include <onyx/atomic.h>
#include <onyx/clock.h>
#include <onyx/cputime.h>
#include <onyx/kcsan.h>
#include <onyx/list.h>
#include <onyx/percpu.h>
#include <onyx/preempt.h>
#include <onyx/rcupdate.h>
#include <onyx/signal.h>
#include <onyx/spinlock.h>
#include <onyx/thread_info.h>

#if __has_include(<platform/thread.h>)
#include <platform/thread.h>
#else
#define exit_arch() \
    do              \
    {               \
    } while (0)
#endif

#include <linux/irqflags_types.h>
#include <linux/lockdep_types.h>
#include <platform/syscall.h>

#define NUM_PRIO 40

#define SCHED_PRIO_VERY_LOW  0
#define SCHED_PRIO_LOW       10
#define SCHED_PRIO_NORMAL    20
#define SCHED_PRIO_HIGH      30
#define SCHED_PRIO_VERY_HIGH 39

__BEGIN_CDECLS

typedef void (*thread_callback_t)(void *);
struct process;
struct mm_address_space;
struct kcov_data;
struct blk_plug;
struct registers;

#define THREAD_STRUCT_CANARY 0xcacacacafdfddead
#define THREAD_DEAD_CANARY   0xdeadbeefbeefdead

typedef struct thread
{
#ifdef CONFIG_PREEMPT_COUNT_IN_THREAD
    struct thread_info arch_thr_info;
#endif
    unsigned long refcount;
    unsigned long canary;
    /* Put arch-independent stuff right here */
    uintptr_t *kernel_stack;
    uintptr_t *kernel_stack_top;
    struct process *owner;
    thread_callback_t entry;
    uint32_t flags;
    int id;
    int status;
    int priority;
    unsigned int cpu;
    unsigned int on_cpu;
    struct thread *next;
    struct list_head list_node;
    unsigned char *fpu_area;
    struct thread *sem_prev;
    struct thread *sem_next;
    struct spinlock lock;
    int errno_val;
    struct rcu_head rcu_head;
    unsigned long addr_limit;
    /* Clear child tid address - It's set by sys_set_tid_address or by sys_clone itself
     * and it's used to futex_wake any threads blocked by join.
     */
    void *ctid;
    void *data;
    struct thread_cputime_info cputime_info;
    struct mm_address_space *aspace;
    struct mm_address_space *active_mm;

    /* Used by the block subsystem to plug up incoming requests */
    struct blk_plug *plug;

    struct registers *regs;
    struct cpumask task_affinity;
    unsigned int pagefault_disabled;
#ifdef CONFIG_ARCH_SUPPORTS_SHADOW_STACKS
    void *shadow_stack;
    void *shadow_stack_base;
    unsigned long shadow_stack_size;
#endif
#ifdef CONFIG_DEBUG_SCHEDULER
    hrtime_t last_finish;
    hrtime_t last_switch_in;
#endif

#ifdef CONFIG_KCOV
    struct kcov_data *kcov_data;
#endif
#ifdef CONFIG_KCSAN
    struct kcsan_ctx kcsan_ctx;
    int kcsan_stack_depth;
#endif
#ifdef CONFIG_LOCKDEP
#define MAX_LOCK_DEPTH 48UL
    u64 curr_chain_key;
    int lockdep_depth;
    unsigned int lockdep_recursion;
    struct held_lock held_locks[MAX_LOCK_DEPTH];
#endif
#ifdef CONFIG_TRACE_IRQFLAGS
    struct irqtrace_events irqtrace;
    unsigned int hardirq_threaded;
    u64 hardirq_chain_key;
    int softirqs_enabled;
    int softirq_context;
    int irq_config;
#endif
    /* And arch dependent stuff in this ifdef */
#ifdef __x86_64__
    void *fs;
    void *gs;
    unsigned long shstk_state;
#elif defined(__riscv)
    void *tp;
#elif defined(__aarch64__)
    unsigned long tpidr;
#endif

#ifdef __cplusplus
    thread()
        : refcount{}, canary{}, kernel_stack{}, kernel_stack_top{}, owner{}, entry{}, flags{}, id{},
          status{}, priority{}, cpu{}, next{}, list_node{}, fpu_area{}, sem_prev{}, sem_next{},
          lock{}, errno_val{}, addr_limit{}, ctid{}, data{}, cputime_info{}, aspace{}, plug{}
#ifdef CONFIG_DEBUG_SCHEDULER
          ,
          last_finish{}, last_switch_in{}
#endif
#ifdef __x86_64__
          ,
          fs{}, gs{}, shstk_state{}
#endif
    {
#ifdef CONFIG_KCSAN
        kcsan_stack_depth = 0;
#endif
#ifdef CONFIG_KCOV
        kcov_data = NULL;
#endif
#ifdef CONFIG_LOCKDEP
        lockdep_recursion = 0;
        curr_chain_key = 0;
        lockdep_depth = 0;
#endif
#ifdef CONFIG_TRACE_IRQFLAGS
        memset(&irqtrace, 0, sizeof(irqtrace));
        irqtrace.hardirq_disable_ip = 0;
        irqtrace.softirq_enable_ip = 0;
        softirqs_enabled = 1;
        softirq_context = 0;
#endif
        active_mm = NULL;
        pagefault_disabled = 0;
        task_affinity = cpumask{};
#ifdef CONFIG_ARCH_SUPPORTS_SHADOW_STACKS
        shadow_stack = shadow_stack_base = NULL;
        shadow_stack_size = 0;
#endif
#ifdef CONFIG_PREEMPT_COUNT_IN_THREAD
        arch_thr_info.preempt_count = 0;
#endif
    }

    /**
     * @brief Sets the address space for the thread
     *
     */
    void set_aspace(mm_address_space *as)
    {
        aspace = as;
    }

    /**
     * @brief Gets the thread's address space
     *
     */
    mm_address_space *get_aspace() const
    {
        return aspace;
    }
#endif

} thread_t;

#ifdef CONFIG_PREEMPT_COUNT_IN_THREAD
static_assert(offsetof(struct thread, arch_thr_info) == 0, "offset needs to be 0");
#endif

#define THREAD_KERNEL        (1 << 0)
#define THREAD_NEEDS_RESCHED (1 << 1)
#define THREAD_IS_DYING      (1 << 2)
#define THREAD_SHOULD_DIE    (1 << 3)
#define THREAD_ACTIVE        (1 << 4)
#define THREAD_RUNNING       (1 << 5)

#ifdef CONFIG_DEBUG_SCHEDULER
#define THREAD_IN_QUEUE           (1 << 6)
#define THREAD_SNOOPED            (1 << 7)
#define THREAD_FASTWAKE           (1 << 8)
#define SCHED_DEBUG_WARN_ON(cond) (WARN_ON(cond))
#else
#define THREAD_IN_QUEUE 0
#define THREAD_SNOOPED  0
#define THREAD_FASTWAKE 0
// clang-format off
#define SCHED_DEBUG_WARN_ON(cond) do {} while(0)
// clang-format on
#endif
#define THREAD_WORKQUEUE (1 << 9)

int sched_init(void);

thread_t *sched_create_thread(thread_callback_t callback, uint32_t flags, void *args);

/* This symbol is percpu, don't use. */
extern struct thread *current_thread;

#ifndef get_current_thread
__attribute__((pure)) static inline struct thread *get_current_thread(void)
{
    return get_per_cpu_stable(current_thread);
}
#define get_current_thread get_current_thread
#endif

hrtime_t sched_sleep(unsigned long ns);

void sched_yield(void);

void set_current_thread(thread_t *t);

void thread_destroy(thread_t *t);

void thread_wake_up(thread_t *thread);
#define TWU_TOLERATE_STOPPED (1 << 0)
bool thread_wake_up_try(thread_t *thread, unsigned int state, unsigned int flags);

void sched_sleep_until_wake(void);

void sched_start_thread(thread_t *thread);

void sched_block(struct thread *thread);

void thread_exit();

struct thread *get_thread_for_cpu(unsigned int cpu);

void sched_init_cpu(unsigned int cpu);

void thread_append_to_global_list(struct thread *t);

void thread_remove_from_list(struct thread *t);

unsigned long thread_get_addr_limit(void);

void *sched_preempt_thread(void *current_stack);

int sched_transition_to_user_thread(struct thread *thread);

#define SCHED_NO_CPU_PREFERENCE (unsigned int) -1

__must_check static inline bool sched_needs_resched(struct thread *thread)
{
    return READ_ONCE(thread->flags) & THREAD_NEEDS_RESCHED;
}

static inline void sched_should_resched(void)
{
    struct thread *t = get_current_thread();
    if (t)
        t->flags |= THREAD_NEEDS_RESCHED;
}

#define set_current_state(state)                                                                \
    do                                                                                          \
    {                                                                                           \
        struct thread *__t = get_current_thread();                                              \
        assert(__t != NULL);                                                                    \
        /* This little implicit full memory barrier pairs with a bunch of places (including the \
         * scheduler, and wakeup spots) */                                                      \
        smp_store_mb(__t->status, state);                                                       \
    } while (0);

static inline void thread_get(struct thread *thread)
{
    __atomic_add_fetch(&thread->refcount, 1, __ATOMIC_ACQUIRE);
}

static inline void thread_put(struct thread *thread)
{
    if (__atomic_sub_fetch(&thread->refcount, 1, __ATOMIC_ACQUIRE) == 0)
        thread_destroy(thread);
}

static inline void thread_set_flag(struct thread *thread, unsigned int flag)
{
    __atomic_or_fetch(&thread->flags, flag, __ATOMIC_RELAXED);
}

void sched_transition_to_idle(void);

static inline void sched_sleep_ms(unsigned long ms)
{
    sched_sleep(ms * NS_PER_MS);
}

static inline void pagefault_disable(void)
{
    struct thread *curr = get_current_thread();
    curr->pagefault_disabled++;
}

static inline void pagefault_enable(void)
{
    struct thread *curr = get_current_thread();
    curr->pagefault_disabled--;
}

static inline struct syscall_frame *task_curr_syscall_frame(void)
{
    struct thread *curr = get_current_thread();
    return ((struct syscall_frame *) curr->kernel_stack_top) - 1;
}

/* Linux files don't like this spin_lock_irqsave... */
#ifndef __IS_LINUX
static inline struct cpumask task_cpu_affinity(struct thread *thread)
{
    struct cpumask mask;
    unsigned long flags;

    flags = spin_lock_irqsave(&thread->lock);
    mask = thread->task_affinity;
    spin_unlock_irqrestore(&thread->lock, flags);
    return mask;
}

static inline struct cpumask task_curr_affinity(void)
{
    return task_cpu_affinity(get_current_thread());
}
#endif

unsigned long sched_total_ctx_switches(void);
unsigned long sched_get_runnable(void);

void wq_worker_sleeping(struct thread *thread);
void wq_worker_running(struct thread *thread);

/**
 * @brief Check if we can sleep (to be used by debugging functions)
 *
 * @return True if we can, else false
 */
bool __can_sleep_internal();

#define MAY_SLEEP() DCHECK(__can_sleep_internal())

#ifdef __cplusplus

namespace native
{
[[noreturn]] void arch_context_switch(thread *prev, thread *next);
int arch_transform_into_user_thread(thread *thread);
}; // namespace native

#endif

__END_CDECLS

#endif
