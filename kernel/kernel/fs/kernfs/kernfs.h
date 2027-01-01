/*
 * Copyright (c) 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#ifndef _KERNFS_INTERNAL_H
#define _KERNFS_INTERNAL_H

#include <onyx/inode.h>
#include <onyx/limits.h>
#include <onyx/ref.h>
#include <onyx/rwlock.h>
#include <onyx/seq_file.h>
#include <onyx/spinlock.h>
#include <onyx/superblock.h>
#include <onyx/types.h>

struct kernfs_node;

struct kernfs_ops
{
    int (*seq_show)(struct seq_file *sf, void *v);
    ssize_t (*write)(struct kernfs_node *node, const char *buf, size_t bytes, off_t off);
    struct inode *(*mkdir)(struct kernfs_node *parent, const char *name, mode_t mode);
    int (*unlink)(struct kernfs_node *kn, const char *name, int flags);
    short (*poll)(void *poll_file, short events, struct file *node);
};

#define KERNFS_DEAD_BIAS (INT_MIN + 1)

struct kernfs_node
{
    refcount_t ref;
    refcount_t active;
    const char *name;
    ino_t ino;
    mode_t mode;
    struct kernfs_node *parent;
    union {
        /* for dirs */
        struct
        {
            int nlink;
            struct list_head children;
            u64 version;
        };
        /* for symlinks */
        struct kernfs_node *link;
        /* for reg */
        const struct kernfs_ops *ops;
    };
    struct spinlock lock;
    struct list_head node;
    void *priv;
};

static inline bool kernfs_dead(struct kernfs_node *node)
{
    return (int) refcount_read(&node->active) < 0;
}

struct kernfs_base
{
    struct kernfs_node *root;
    ino_t next_ino;
    struct rwlock lock;
};

extern struct kernfs_base *sysfs_base;

struct kernfs_inode
{
    struct inode inode;
    struct kernfs_node *node;
};

struct kernfs_super
{
    struct superblock sb;
    struct kernfs_base *base;
};

#define KERNFS_INODE(ino) (container_of((ino), struct kernfs_inode, inode))

static inline void kernfs_get(struct kernfs_node *node)
{
    WARN_ON(refcount_read(&node->ref) == 0);
    refcount_inc(&node->ref);
}

void kernfs_delete(struct kernfs_node *node);

static inline void kernfs_put(struct kernfs_node *node)
{
    if (refcount_dec_and_test(&node->ref))
        kernfs_delete(node);
}

void kernfs_free_inode(struct inode *inode);
struct kernfs_inode *kern_new_inode(struct kernfs_super *sb, struct kernfs_node *node);
struct kernfs_node *kernfs_new_node(struct kernfs_base *base, const char *name,
                                    struct kernfs_node *parent, mode_t mode, void *priv,
                                    const struct kernfs_ops *kops);
#endif
