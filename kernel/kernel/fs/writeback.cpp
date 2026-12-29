/*
 * Copyright (c) 2019 - 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#define DEFINE_CURRENT
#include <errno.h>
#include <stdio.h>

#include <onyx/block.h>
#include <onyx/filemap.h>
#include <onyx/gen/trace_writeback.h>
#include <onyx/mm/flush.h>
#include <onyx/scheduler.h>
#include <onyx/superblock.h>
#include <onyx/vfs.h>

/* Brief comment on lock ordering in this file:
 * Lock ordering goes like this:
 *  wbdev -> inode
 * Any attempt to grab the wbdev with the inode lock must drop the inode lock beforehand.
 */

static void flush_thr_init(void *arg);

namespace flush
{

DEFINE_RWLOCK(wbdev_list_lock);
DEFINE_LIST(wbdev_list);

/* Run the writeback thread every 10s, if needed */
static constexpr unsigned long wb_run_delta_ms = 10000;

void writeback_dev::init()
{
    {
        scoped_rwlock<rw_lock::write> g{wbdev_list_lock};
        list_add_tail(&wbdev_list_node, &wbdev_list);
    }

    thread = sched_create_thread(flush_thr_init, THREAD_KERNEL, (void *) this);
    assert(thread != nullptr);
    sched_start_thread(thread);
}

static int writeback_inode(struct inode *inode, unsigned int sync_flags)
{
    const ino_t inum = inode->i_inode;
    const dev_t dev = inode->i_dev;
    struct writepages_info winfo;
    winfo.start = 0;
    winfo.end = ULONG_MAX;
    winfo.flags = 0;

    if (sync_flags & WB_FLAG_SYNC)
        winfo.flags |= WRITEPAGES_SYNC;

    unsigned int flags;

    DCHECK(inode->i_flags & I_WRITEBACK);

    {
        scoped_lock g{inode->i_lock};
        flags = inode->i_flags & I_DIRTYALL;
        // Note: We clear I_DIRTY here. Any posterior dirty will re-dirty the inode.
        inode->i_flags &= ~I_DIRTY;
    }

    if (flags & I_DATADIRTY)
    {
        int st;

        CHECK(inode->i_pages->ops->writepages != nullptr);
        if (sync_flags & WB_FLAG_SYNC)
            st = inode->i_fops->fsyncdata(inode, &winfo);
        else
            st = inode->i_pages->ops->writepages(inode, &winfo);
        if (st < 0)
            return st;
    }

    if (flags & I_DIRTY)
    {
        TRACE_EVENT_DURATION(wb_write_inode, inum, dev);
        int st = 0;
        if (inode->i_sb && inode->i_sb->s_ops->flush_inode)
            st = inode->i_sb->s_ops->flush_inode(inode, sync_flags & WB_FLAG_SYNC);
        if (st < 0)
            return st;
    }

    {
        scoped_lock g{inode->i_lock};
        // Note: we cleared I_DIRTY before, so don't do it again; that would lead to data loss.
        inode->i_flags &= (~flags | I_DIRTY);

        /* Re-dirty if FILEMAP_MARK_DIRTY is set */
        scoped_lock g2{inode->i_pages->page_lock};
        if (inode->i_pages->vm_pages.mark_is_set(FILEMAP_MARK_DIRTY))
            inode->i_flags |= I_DATADIRTY;
        // Ok, now we have the proper I_DIRTY flags set. end_inode_writeback will deal with
        // requeuing it if need be.
    }

    return 0;
}

void writeback_dev::end_inode_writeback(struct inode *ino)
{
    lock();
    spin_lock(&ino->i_lock);
    DCHECK(ino->i_flags & I_WRITEBACK);
    /* Unset I_WRITEBACK and re-queue the inode if need be */
    ino->i_flags &= ~I_WRITEBACK;

    if (ino->i_flags & I_DIRTYALL)
        add_inode(ino);
    spin_unlock(&ino->i_lock);
    wake_address(ino);
    unlock();
}

void writeback_dev::sync(const struct writeback_opts &opts)
{
    struct inode *ino, *next;
    DEFINE_LIST(io_list);
    TRACE_EVENT_DURATION(wb_wbdev_run);
    lock();

    /* Go through the dirty inodes list, set I_WRITEBACK and then splice the list into io_list.
     * We'll then work with that *without the lock*. Dirtying inode code will avoid
     * putting I_WRITEBACK inodes into the dirty_inodes list, which saves our bacon here.
     */
    list_for_each_entry_safe (ino, next, &dirty_inodes, i_dirty_inode_node)
    {
        scoped_lock g{ino->i_lock};
        DCHECK(!(ino->i_flags & I_WRITEBACK));
        DCHECK(ino->i_flags & (I_DIRTY | I_DATADIRTY));

        if (!opts.sb || opts.sb == ino->i_sb)
        {
            list_remove(&ino->i_dirty_inode_node);
            list_add_tail(&ino->i_dirty_inode_node, &io_list);
            ino->i_flags |= I_WRITEBACK;
        }
    }

    /* Relevant dirty inodes are collected, these inodes are I_WRITEBACK. I_WRITEBACK inodes will
     * not go away.
     */
    unlock();

    /* Now do writeback */
    list_for_each_entry_safe (ino, next, &io_list, i_dirty_inode_node)
    {
        DCHECK(ino->i_flags & I_WRITEBACK);

        list_remove(&ino->i_dirty_inode_node);
        writeback_inode(ino, opts.flags);
        end_inode_writeback(ino);
    }
}

void writeback_dev::run()
{
    trace_wb_wbdev_create();
    while (true)
    {
        if (!list_is_empty(&dirty_inodes))
            sync(writeback_opts{});

        /* This (implicit) memory barrier pairs with the wakeup. Either waking observes us in S
         * state, or we observe the wakeup conditions. */
        set_current_state(THREAD_UNINTERRUPTIBLE);
        if (!list_is_empty(&dirty_inodes))
        {
            lock();
            wake_delayed();
            unlock();
        }

        /* go sleep */
        sched_yield();
    }
}

void writeback_dev::wake_delayed()
{
    MUST_HOLD_LOCK(&__lock);
    if (!(wb_flags & WB_FLAG_DELAYED_QUEUED))
    {
        delayed_wake.deadline = clocksource_get_time() + (wb_run_delta_ms * NS_PER_MS);
        timer_queue_clockevent(&delayed_wake);
        wb_flags |= WB_FLAG_DELAYED_QUEUED;
    }
}

void writeback_dev::add_inode(struct inode *ino)
{
    DCHECK(!(ino->i_flags & I_WRITEBACK));
    bool should_wake = list_is_empty(&dirty_inodes);
    list_add_tail(&ino->i_dirty_inode_node, &dirty_inodes);
    if (should_wake)
        wake_delayed();
}

void writeback_dev::remove_inode(struct inode *ino)
{
    list_remove(&ino->i_dirty_inode_node);
}

} // namespace flush

static unsigned int background_ratio = 10;
static unsigned int dirty_ratio = 20;

void balance_dirty_pages(struct vm_object *obj)
{
    struct inode *inode = obj->ino;
    flush::writeback_dev *dev;
    unsigned long nr_dirty, total_mem;

    if (!inode->i_sb || !inode->i_sb->s_bdev)
        return;

    dev = bdev_get_wbdev(inode);
    nr_dirty = global_dirty_pages();
    total_mem = global_total_pages();

    /* TODO: make these ratios not-fixed */
    if (total_mem / background_ratio <= nr_dirty)
        dev->wake();

    (void) dirty_ratio;
    if (nr_dirty * 5 >= total_mem)
    {
        /* TODO: properly calculate bandwidth and wait appropriately... */
        sched_sleep_ms(10);
    }

    if (current)
        current->nr_dirtied = 0;
}

void flush_thr_init(void *arg)
{
    flush::writeback_dev *b = reinterpret_cast<flush::writeback_dev *>(arg);
    b->run();
}

void flush_init()
{
}

void flush_add_inode(struct inode *ino)
{
    // HACK! the inode - file - vm_object scheme we have is currently so screwed up, that some
    // inodes can end up with no i_sb. This is bad. Let's ignore this problem for the time being.
    // One cannot writeback those inodes. Oh no! They were not supposed to be written back anyway.
    if (!ino->i_sb)
        return;
    auto dev = bdev_get_wbdev(ino);
    ino->i_flush_dev = dev;
    dev->add_inode(ino);
}

void flush_remove_inode(struct inode *ino)
{
    // HACK! See flush_add_inode()'s comment.
    if (!ino->i_sb)
        return;
    auto dev = bdev_get_wbdev(ino);
    dev->remove_inode(ino);
    ino->i_flush_dev = nullptr;
}

void flush_do_sync()
{
    /* TODO: This sub-optimal and will need to be changed when writeback becomes async */
    scoped_rwlock<rw_lock::read> g{flush::wbdev_list_lock};
    list_for_every (&flush::wbdev_list)
    {
        flush::writeback_dev *wbdev = flush::writeback_dev::from_list_head(l);
        wbdev->sync(flush::writeback_dev::writeback_opts{WB_FLAG_SYNC, nullptr});
    }
}

static void sync_inodes_sb(struct superblock *sb)
{
    struct inode *inode, *prev = nullptr;
    struct writepages_info info;

    info.start = 0;
    info.end = ULONG_MAX;
    info.flags = WRITEPAGES_SYNC;

    spin_lock(&sb->s_ilock);
    list_for_each_entry (inode, &sb->s_inodes, i_sb_list_node)
    {
        spin_lock(&inode->i_lock);
        /* Bail early if nothing interesting seems to be happening. */
        if (inode->i_flags & I_FREEING ||
            !(inode->i_flags & (I_DIRTYALL | I_WRITEBACK) ||
              inode->i_pages->vm_pages.mark_is_set(FILEMAP_MARK_DIRTY) ||
              inode->i_pages->vm_pages.mark_is_set(FILEMAP_MARK_WRITEBACK)))
        {
            spin_unlock(&inode->i_lock);
            continue;
        }

        /* This holds our place in the inodes list. It will not be removed as long as we have a
         * reference to the inode, so only drop it once we've moved on to the next one. */
        inode_ref(inode);
        spin_unlock(&inode->i_lock);
        spin_unlock(&sb->s_ilock);

        if (prev)
            inode_unref(prev);
        prev = inode;

        /* Wait for ongoing flushing work */
        inode_wait_writeback(inode);
        /* Wait for ongoing writeback on the actual pages, and handle whatever was redirtied in the
         * meantime. Leave the dirty flags alone, the inode may be in dirty_inodes. */
        filemap_writepages(inode, &info);
        if (inode->i_flags & I_DIRTY && sb->s_ops->flush_inode)
            sb->s_ops->flush_inode(inode, true);
        spin_lock(&sb->s_ilock);
    }

    spin_unlock(&sb->s_ilock);
    if (prev)
        inode_unref(prev);
}

void sync_filesystem(struct superblock *sb)
{
    struct blockdev *bdev = sb->s_bdev;

    /* Bah. We love special casing. */
    if (!bdev)
        return;

    auto wbdev = bdev->wbdev.get();
    DCHECK(wbdev);

    /* First sync-writeback all dirty inodes belonging to the superblock */
    wbdev->sync(flush::writeback_dev::writeback_opts{WB_FLAG_SYNC, sb});
    /* Wait for ongoing writeback */
    sync_inodes_sb(sb);
    /* Then sync the bdev */
    bdev_sync(bdev);
}

void sys_sync()
{
    flush_do_sync();
}
