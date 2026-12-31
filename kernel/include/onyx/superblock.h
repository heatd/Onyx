/*
 * Copyright (c) 2017 - 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#ifndef _ONYX_SUPERBLOCK_H
#define _ONYX_SUPERBLOCK_H

#include <sys/statfs.h>

#include <onyx/list.h>
#include <onyx/lru.h>
#include <onyx/mm/shrinker.h>
#include <onyx/mutex.h>
#include <onyx/rcupdate.h>
#include <onyx/ref.h>
#include <onyx/rwlock.h>
#include <onyx/spinlock.h>
#include <onyx/types.h>

struct file;
struct bio_req;
struct blockdev;
struct mount;
struct fs_mount;
struct inode;
struct superblock;

#define SB_FLAG_NODIRTY   (1 << 20)
#define SB_FLAG_IN_MEMORY (1 << 21)
#define SB_FLAG_DEAD      (1 << 22)

#define SB_RDONLY 1
#define SB_SILENT 32768

#define SB_INTERNAL_FLAGS (SB_FLAG_IN_MEMORY | SB_FLAG_NODIRTY | SB_FLAG_DEAD)

struct super_ops
{
    int (*flush_inode)(struct inode *inode, bool in_sync);
    void (*evict_inode)(struct inode *inode);
    int (*statfs)(struct statfs *buf, struct superblock *sb);
    int (*umount)(struct mount *mnt);
    int (*shutdown)(struct superblock *sb);
    void (*free_inode)(struct inode *inode);
    int (*reconfigure)(struct superblock *sb, unsigned int new_sb);
};

struct superblock
{
    struct list_head s_inodes;
    struct spinlock s_ilock;
    void *s_helper;
    unsigned int s_block_size;
    refcount_t s_refs;
    /* References that _aren't_ on the super itself, but on the struct superblock only. While a
     * passive ref is held, the superblock struct is valid. */
    refcount_t s_passive_refs;
    const struct super_ops *s_ops;
    struct blockdev *s_bdev;
    dev_t s_devnr;
    unsigned long s_flags;
    unsigned long s_remount_ro_pending;
    unsigned long s_orphan_count;
#ifdef __cplusplus
    struct mutex s_rename_lock{1};
    struct rwlock s_lock{0};
#else
    struct mutex s_rename_lock;
    struct rwlock s_lock;
#endif
    struct list_head s_mounts;
    struct list_head s_super_list;
    struct lru_list s_dcache_lru;
    union {
        struct shrinker s_shrinker;
        struct rcu_head s_rcu;
    };
    struct fs_mount *s_type;
    struct dentry *s_root;
};

__BEGIN_CDECLS

static inline bool sb_rdonly(struct superblock *sb)
{
    return READ_ONCE(sb->s_flags) & SB_RDONLY;
}

void superblock_init(struct superblock *sb, unsigned int sb_flags);
struct inode *superblock_find_inode(struct superblock *sb, ino_t inode);
void superblock_add_inode_unlocked(struct superblock *sb, struct inode *inode);
void superblock_add_inode(struct superblock *sb, struct inode *inode);
void superblock_remove_inode(struct superblock *sb, struct inode *inode);
void superblock_kill(struct superblock *sb);
void sb_shutdown(struct superblock *sb);
int sb_generic_shutdown(struct superblock *sb);

struct page_iov;

int sb_read_bio(struct superblock *sb, struct page_iov *vec, size_t nr_vecs, size_t block_number);
int sb_write_bio(struct superblock *sb, struct page_iov *vec, size_t nr_vecs, size_t block_number,
                 void (*endio)(struct bio_req *), void *b_private);

bool sb_check_callbacks(struct superblock *sb);

static inline void super_get(struct superblock *sb)
{
    refcount_inc(&sb->s_refs);
}

static inline bool super_put(struct superblock *sb)
{
    return refcount_dec_and_test(&sb->s_refs);
}

static inline bool super_try_hold(struct superblock *sb)
{
    return refcount_inc_not_zero(&sb->s_passive_refs);
}

static inline void super_hold(struct superblock *sb)
{
    refcount_inc(&sb->s_passive_refs);
}

void __super_drop_final(struct superblock *sb);

static inline void super_drop(struct superblock *sb)
{
    if (refcount_dec_and_test(&sb->s_passive_refs))
        __super_drop_final(sb);
}

static inline void super_lock(struct superblock *sb)
{
    rw_lock_write(&sb->s_lock);
}

static inline void super_unlock(struct superblock *sb)
{
    rw_unlock_write(&sb->s_lock);
}

static inline void super_lock_shared(struct superblock *sb)
{
    rw_lock_read(&sb->s_lock);
}

static inline void super_unlock_shared(struct superblock *sb)
{
    rw_unlock_read(&sb->s_lock);
}

static inline bool super_dead(struct superblock *sb)
{
    return READ_ONCE(sb->s_flags) & SB_FLAG_DEAD;
}

void register_super(struct superblock *sb);

void for_each_super(void (*func)(struct superblock *sb, void *priv), void *priv);

__END_CDECLS

#endif
