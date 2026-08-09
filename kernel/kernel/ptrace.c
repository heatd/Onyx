/*
 * Copyright (c) 2017 - 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#define DEFINE_CURRENT
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ptrace.h>

#include <onyx/process.h>
#include <onyx/ptrace.h>

#include <linux/lockdep.h>
#include <uapi/clone.h>
#include <uapi/user.h>

static void ptrace_add_traced(struct process *parent, struct process *child)
{
    list_add_tail(&child->ptrace_node, &parent->ptraced);
}

static void ptrace_detach(struct process *traced)
{
    /* For now, very simple. */
    list_remove(&traced->ptrace_node);
    rcu_assign_pointer(traced->tracer, NULL);
    traced->ptrace_flags = 0;
    /* TODO: unstuck task if in TRACE status */
}

void exit_ptrace(void)
{
    struct process *traced, *next;

    /* Detach all traced children */
    // lockdep_tasklist_lock_held_write();
    list_for_each_entry_safe (traced, next, &current->ptraced, ptrace_node)
        ptrace_detach(traced);
}

void ptrace_release_task(struct process *task)
{
    lockdep_assert_held(&task->sighand->signal_lock);

    WARN_ON(rcu_access_pointer(task->tracer) != current);
    list_remove(&task->ptrace_node);
    rcu_assign_pointer(task->tracer, NULL);
}

static int ptrace_traceme(void)
{
    int err = -EPERM;

    /* tasklist_lock excludes against other tracers and exiting processes. */
    write_lock(&tasklist_lock);
    if (!current->tracer)
    {
        rcu_assign_pointer(current->tracer, current->parent);
        ptrace_add_traced(current->tracer, current);
        err = 0;
    }
    write_unlock(&tasklist_lock);
    return err;
}

static long ptrace_check_trace(struct process *task)
{
    long err;

    spin_lock(&task->sighand->signal_lock);
    err = -ESRCH;
    /* Check if we're tracing the task */
    if (rcu_access_pointer(task->tracer) != current)
        goto out;
    /* Check if it's in a traced status */
    if (READ_ONCE(task->thr->status) == THREAD_TRACED)
        err = 0;
    /* Pairs with __ptrace_stop() */
    smp_rmb();
out:
    spin_unlock(&task->sighand->signal_lock);
    return err;
}

#define PT_O_MASK \
    (PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEVFORK | PTRACE_O_TRACEFORK | PTRACE_O_TRACECLONE)

static int ptrace_setoptions(struct process *task, unsigned long data)
{
    if (data & ~PT_O_MASK)
        return -EINVAL;

    task->ptrace_flags &= ~PT_O_MASK;
    task->ptrace_flags |= data;
    return 0;
}

int __ptrace_stop(int code, unsigned long message, siginfo_t *info)
{
    int sigcode;

    /* Set ptrace information and suspend. */
    current->exit_code = code;
    current->ptrace_message = message;
    current->ptrace_siginfo = info;

    if ((code & 0x7f) == SIGTRAP)
        sigcode = CLD_TRAPPED;
    else
        sigcode = CLD_STOPPED;
    /* Pairs with ptrace_check_trace() & co. Tracers must observe the metadata if they observe
     * TRACED. */
    smp_wmb();
    set_current_state(THREAD_TRACED);
    spin_unlock(&current->sighand->signal_lock);

    read_lock(&tasklist_lock);
    notify_process_stop_cont(current, sigcode);
    read_unlock(&tasklist_lock);
    /* The task is traced (or was woken up), tracer was woken up/signalled. Try and have some
     * sleep... */
    sched_yield();
    spin_lock(&current->sighand->signal_lock);
    current->ptrace_siginfo = NULL;
    sigcode = current->exit_code;
    current->ptrace_message = current->exit_code = 0;
    return sigcode;
}

void ptrace_stop(unsigned int code, unsigned long message)
{
    siginfo_t info = {};

    info.si_code = code;
    info.si_signo = code & 0x7f;
    info.si_pid = current->pid_;
    info.si_uid = current->cred.euid;
    spin_lock(&current->sighand->signal_lock);
    __ptrace_stop(code, message, &info);
    spin_unlock(&current->sighand->signal_lock);
}

void ptrace_event(unsigned int event, unsigned long message)
{
    ptrace_stop(event << 8 | SIGTRAP, message);
}

void ptrace_syscall(void)
{
    int sig = SIGTRAP;
    siginfo_t info;

    memset(&info, 0, sizeof(info));
    spin_lock(&current->sighand->signal_lock);
    if (current->ptrace_flags & PTRACE_O_TRACESYSGOOD)
        sig |= 0x80;
    info.si_signo = SIGTRAP;
    info.si_code = sig;
    info.si_pid = current->pid_;
    info.si_uid = current->cred.euid;
    sig = __ptrace_stop(sig, 0, &info);
    if (sig == 0)
    {
        spin_unlock(&current->sighand->signal_lock);
        return;
    }

    memset(&info, 0, sizeof(info));
    rcu_read_lock();
    info.si_code = SI_USER;
    info.si_signo = sig;
    /* XXX what if tracer goes away? like on a detach. */
    info.si_pid = task_tgid(rcu_dereference(current->tracer));
    info.si_uid = rcu_dereference(current->tracer)->cred.euid;
    rcu_read_unlock();
    spin_unlock(&current->sighand->signal_lock);
    kernel_raise_signal(sig, current, 0, &info);
}

static bool is_valid_signal(int sig)
{
    return sig >= 0 && sig < NSIG;
}

static int ptrace_cont(struct process *task, long request, unsigned long data)
{
    if (!is_valid_signal(data))
        return -EINVAL;

    if (request == PTRACE_SYSCALL)
    {
        /* Next time this task hits syscall enter or exit, it will trigger extra work. */
        set_task_flag(task, TF_SYSCALL_WORK);
    }

    task->exit_code = data;

    /* Not supposed to fail. */
    WARN_ON(!thread_wake_up_try(task->thr, THREAD_TRACED, 0));
    return 0;
}

static long ptrace_getregset(struct process *task, unsigned long regset, struct iovec *iov)
{
    struct iovec_iter iter;
    struct iovec kiov;
    int err;

    if (copy_from_user(&kiov, iov, sizeof(kiov)) < 0)
        return -EFAULT;

    iovec_iter_init_uiov(&iter, &kiov, 1, kiov.iov_len);
    err = arch_getregsetv(task, regset, &iter);
    if (err < 0)
        return err;
    /* err = bytes read. */
    kiov.iov_len = err;
    return copy_to_user(iov, &kiov, sizeof(kiov));
}

static long ptrace_getsiginfo(struct process *task, siginfo_t *uinfo)
{
    siginfo_t info, *kinfo;
    int err = -EINVAL;

    spin_lock(&task->sighand->signal_lock);
    kinfo = task->ptrace_siginfo;
    if (kinfo)
        memcpy(&info, kinfo, sizeof(info));
    spin_unlock(&task->sighand->signal_lock);
    if (kinfo)
        err = copy_to_user(uinfo, &info, sizeof(info));
    return err;
}

long sys_ptrace(long request, pid_t pid, void *addr, void *data, void *addr2)
{
    struct process *task;
    long err;

    if (request == PTRACE_TRACEME)
        return ptrace_traceme();
    task = get_process_from_pid(pid);
    if (!task)
        return -ESRCH;

    err = ptrace_check_trace(task);
    if (err)
        goto out;

    switch (request)
    {
        case PTRACE_SETOPTIONS:
            err = ptrace_setoptions(task, (unsigned long) data);
            break;
        case PTRACE_CONT:
        case PTRACE_SYSCALL:
            err = ptrace_cont(task, request, (unsigned long) data);
            break;
        case PTRACE_GETSIGINFO:
            err = ptrace_getsiginfo(task, (siginfo_t *) data);
            break;
        case PTRACE_GETREGSET:
            err = ptrace_getregset(task, (unsigned long) addr, data);
            break;
        case PTRACE_GETEVENTMSG:
            err = copy_to_user(data, &task->ptrace_message, sizeof(task->ptrace_message));
            break;
        default:
            err = arch_ptrace(request, task, (unsigned long) addr, (unsigned long) data,
                              (unsigned long) addr2);
            break;
    }
out:
    process_put(task);
    return err;
}

void ptrace_handle_clone(struct process *child, unsigned int clone_flags)
{
    unsigned int clone_type;
    // lockdep_tasklist_lock_held_write();

    clone_type = PTRACE_EVENT_FORK;
    if (clone_flags & CLONE_VFORK)
        clone_type = PTRACE_EVENT_VFORK;
    else if (clone_flags & CLONE_THREAD)
        clone_type = PTRACE_EVENT_CLONE;

    /* Not tracing this? ok. */
    if (!(current->ptrace_flags & (1U << clone_type)))
        return;
    /* Assign ourselves as the tracer */
    rcu_assign_pointer(child->tracer, current->tracer);
    ptrace_add_traced(current->tracer, child);
    child->ptrace_flags = current->ptrace_flags;

    siginfo_t info = {};
    info.si_signo = SIGSTOP;
    info.si_code = SI_KERNEL;
    WARN_ON(__send_signal_to_task(SIGSTOP, child, 0, &info, PIDTYPE_PID) != 0);
}

void ptrace_handle_post_clone(unsigned int clone_flags, pid_t newpid)
{
    /* Do any sleeping in clone after we dropped all locks. */
    unsigned int clone_type;

    clone_type = PTRACE_EVENT_FORK;
    if (clone_flags & CLONE_VFORK)
        clone_type = PTRACE_EVENT_VFORK;
    else if (clone_flags & CLONE_THREAD)
        clone_type = PTRACE_EVENT_CLONE;

    /* Not tracing this? ok. */
    if (!(current->ptrace_flags & (1U << clone_type)))
        return;
    ptrace_event(clone_type, newpid);
}
