/*
 * Copyright (c) 2017 - 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include <onyx/block.h>
#include <onyx/dentry.h>
#include <onyx/fs_mount.h>
#include <onyx/superblock.h>
#include <onyx/vfs.h>

DEFINE_LIST(super_list);
struct spinlock super_list_lock = __SPIN_LOCK_UNLOCKED(super_list_lock);

static int sb_scan_objects(struct shrinker *s, struct shrink_control *ctl);
static int sb_shrink_objects(struct shrinker *s, struct shrink_control *ctl);

void superblock_init(struct superblock *sb, unsigned int sb_flags)
{
    INIT_LIST_HEAD(&sb->s_inodes);
    INIT_LIST_HEAD(&sb->s_mounts);
    sb->s_refs = sb->s_passive_refs = REFCOUNT_INIT(1);
    spinlock_init(&sb->s_ilock);
    sb->s_flags = sb_flags;
    sb->s_remount_ro_pending = 0;
    sb->s_orphan_count = 0;
    sb->s_bdev = NULL;
    sb->s_root = NULL;
    rwlock_init(&sb->s_lock);
    mutex_init(&sb->s_rename_lock);
    lru_list_init(&sb->s_dcache_lru);
    sb->s_shrinker.name = "superblock";
    sb->s_shrinker.flags = SHRINKER_NEEDS_IO;
    sb->s_shrinker.scan_objects = sb_scan_objects;
    sb->s_shrinker.shrink_objects = sb_shrink_objects;
    shrinker_register(&sb->s_shrinker);
}

int sb_read_bio(struct superblock *sb, struct page_iov *vec, size_t nr_vecs, size_t block_number)
{
    struct bio_req *r = bio_alloc(GFP_NOFS, nr_vecs);
    if (!r)
        return -ENOMEM;

    r->sector_number = block_number * (sb->s_block_size / sb->s_bdev->sector_size);
    r->flags = BIO_REQ_READ_OP;
    memcpy(r->vec, vec, nr_vecs * sizeof(struct page_iov));

    int st = bio_submit_req_wait(sb->s_bdev, r);
    bio_put(r);
    return st;
}

int sb_write_bio(struct superblock *sb, struct page_iov *vec, size_t nr_vecs, size_t block_number,
                 void (*endio)(struct bio_req *), void *b_private)
{
    struct bio_req *r = bio_alloc(GFP_NOFS, nr_vecs);
    if (!r)
        return -ENOMEM;

    r->b_end_io = endio;
    r->sector_number = block_number * (sb->s_block_size / sb->s_bdev->sector_size);
    r->flags = BIO_REQ_WRITE_OP;
    r->b_private = b_private;
    memcpy(r->vec, vec, nr_vecs * sizeof(struct page_iov));

    int st = bio_submit_request(sb->s_bdev, r);
    bio_put(r);
    return st;
}

#define shrinker_to_sb(s) container_of(s, struct superblock, s_shrinker)

static int sb_scan_objects(struct shrinker *s, struct shrink_control *ctl)
{
    struct superblock *sb = shrinker_to_sb(s);
    struct dcache_scan_result res = {};
    lru_list_walk(&sb->s_dcache_lru, scan_dcache_lru_one, &res);
    ctl->target_objs = res.scanned_bytes;
    return 0;
}

struct shrink_data
{
    struct list_head shrink_list;
};

void shrink_list(struct shrink_data *s);

static int sb_shrink_objects(struct shrinker *s, struct shrink_control *ctl)
{
    struct superblock *sb = shrinker_to_sb(s);
    struct dcache_shrink_result res = {0, ctl->target_objs};
    INIT_LIST_HEAD(&res.reclaim_list);
    lru_list_walk(&sb->s_dcache_lru, shrink_dcache_lru_one, &res);
    ctl->nr_freed = ctl->target_objs - res.to_shrink_objs;
    struct shrink_data sdata;
    INIT_LIST_HEAD(&sdata.shrink_list);
    list_move(&sdata.shrink_list, &res.reclaim_list);
    shrink_list(&sdata);
    return 0;
}

void inode_release(struct inode *);

static void sb_reap_inodes(struct superblock *sb)
{
    /* TODO: All of this code really is super suspicious. The hope is that this inodes are so dead
     * and burried that no one else looks at this. */
    DEFINE_LIST(reap_list);
    spin_lock(&sb->s_ilock);

    /* Lets be careful, the fs might be using the other inodes for stuff. */
    list_for_every_safe (&sb->s_inodes)
    {
        struct inode *ino = container_of(l, inode, i_sb_list_node);
        spin_lock(&ino->i_lock);
        if (ino->i_refc != 0)
        {
            spin_unlock(&ino->i_lock);
            continue;
        }

        ino->i_flags |= I_FREEING;
        list_remove(&ino->i_sb_list_node);
        list_add_tail(&ino->i_sb_list_node, &reap_list);

        spin_unlock(&ino->i_lock);
    }

    spin_unlock(&sb->s_ilock);

    list_for_every_safe (&reap_list)
    {
        struct inode *ino = container_of(l, inode, i_sb_list_node);
        inode_release(ino);
    }
}

int sb_generic_shutdown(struct superblock *sb)
{
    WARN_ON(!sb->s_root);

    sync_filesystem(sb);
    dentry_shrink_subtree(sb->s_root);
    WARN_ON(sb->s_root->d_ref != 1);
    dput(sb->s_root);
    sb->s_root = NULL;
    sb_reap_inodes(sb);
    return 0;
}

void sb_shutdown(struct superblock *sb)
{
    sb->s_ops->shutdown(sb);
    if (sb->s_bdev)
    {
        bdev_sync(sb->s_bdev);
        bdev_release(sb->s_bdev);
    }

    shrinker_unregister(&sb->s_shrinker);
    WARN_ON(!list_is_empty(&sb->s_inodes));
    WARN_ON(refcount_read(&sb->s_refs) != 0);
    /* Other users might be holding the superblock itself, so we might not be able to free it just
     * yet. */
    super_drop(sb);
}

bool sb_check_callbacks(struct superblock *sb)
{
    const struct super_ops *ops = sb->s_ops;

    if (!ops)
    {
        pr_err("super: sb %s does not have s_ops\n", sb->s_type->name);
        return false;
    }

    if (!ops->shutdown)
    {
        pr_err("super: sb %s does not have ->shutdown\n", sb->s_type->name);
        return false;
    }

    return true;
}

void register_super(struct superblock *sb)
{
    spin_lock(&super_list_lock);
    list_add_tail_rcu(&sb->s_super_list, &super_list);
    spin_unlock(&super_list_lock);
}

static void remove_super(struct superblock *sb)
{
    DCHECK(super_dead(sb));

    spin_lock(&super_list_lock);
    list_remove_rcu(&sb->s_super_list);
    spin_unlock(&super_list_lock);
}

void for_each_super(void (*func)(struct superblock *sb, void *priv), void *priv)
{
    struct superblock *sb, *last = NULL;

    spin_lock(&super_list_lock);
    list_for_each_entry (sb, &super_list, s_super_list)
    {
        if (super_dead(sb))
            continue;
        /* Stabilize the super itself, just before dropping the list lock. Note that the super might
         * be dying, or dead. We'll see soon. */
        if (!super_try_hold(sb))
            continue;
        spin_unlock(&super_list_lock);

        super_lock_shared(sb);

        /* If the super is dead (we can now know, since we hold the super lock), skip doing whatever
         * we were going to do. */
        if (!super_dead(sb))
            func(sb, priv);
        super_unlock_shared(sb);
        /* Drop the passive ref to the last super we looked at */
        if (last)
            super_drop(last);
        last = sb;
        spin_lock(&super_list_lock);
    }

    spin_unlock(&super_list_lock);
    if (last)
        super_drop(last);
}

void __super_drop_final(struct superblock *sb)
{
    remove_super(sb);
    kfree_rcu(sb, s_rcu);
}
