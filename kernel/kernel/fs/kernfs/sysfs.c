/*
 * Copyright (c) 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include <onyx/fs_mount.h>
#include <onyx/mm/slab.h>

#include <linux/kobject.h>
#include <linux/list.h>

#include "kernfs.h"

/**
 * @brief Depth-first search walk aid.
 *
 */
struct sysfs_walk_state
{
    struct kernfs_node *root;
    struct kernfs_node *current;
};

static struct kernfs_node *sysfs_next(struct sysfs_walk_state *state)
{
    struct kernfs_node *node;

    node = state->current;

    /* Done. */
    if (!state->root)
        return NULL;

    /* We shouldn't get dead nodes, nor non-directories. */
    DCHECK(refcount_read(&node->ref) != 0);
    CHECK(S_ISDIR(node->mode));
    /* As long as we're a directory, and have children, we will not be able to whack it. So we
     * do a depth-first search. */
    while (S_ISDIR(node->mode) && !list_is_empty(&node->children))
        node = list_first_entry(&node->children, struct kernfs_node, node);
    return node;
}

static void sysfs_deleted(struct sysfs_walk_state *state, struct kernfs_node *parent,
                          struct kernfs_node *deleted)
{
    /* Note: deleted is possibly freed and only used for pointer comparison. */
    if (deleted == state->root)
        state->root = NULL;
    else
        state->current = parent;
}

void sysfs_remove_dir(struct kobject *kobj)
{
    struct kernfs_base *base = sysfs_base;
    struct sysfs_walk_state walk = {.root = kobj->node, .current = kobj->node};
    struct kernfs_node *node, *parent;

    CHECK(walk.root);
    rw_lock_write(&base->lock);

    for (node = sysfs_next(&walk); node; node = sysfs_next(&walk))
    {
        parent = node->parent;

        pr_warn("visiting %s, parent %s\n", node->name, parent->name);
        if (S_ISDIR(node->mode))
        {
            WARN_ON(!list_is_empty(&node->children));
            WARN_ON(node->nlink != 2);
            node->nlink = 0;
            parent->nlink--;
        }

        list_del_init(&node->node);
        parent->version++;
        pr_warn("old refs: %x\n", refcount_read(&node->active));
        __atomic_add_fetch(&node->active.refs, KERNFS_DEAD_BIAS, __ATOMIC_RELAXED);
        pr_warn("new refs: %x\n", refcount_read(&node->active));
        kernfs_put(node);
        kernfs_put(parent);
        sysfs_deleted(&walk, parent, node);
    }

    rw_unlock_write(&base->lock);
}

static const struct super_ops kernfs_sb_ops;

static struct superblock *sysfs_mount(struct vfs_mount_info *info)
{
    struct kernfs_base *base = sysfs_base;
    struct kernfs_inode *inode;
    struct kernfs_super *sb = kmalloc(sizeof(*sb), GFP_KERNEL);
    if (!sb)
        return ERR_PTR(-ENOMEM);

    superblock_init(&sb->sb, info->mnt_flags);
    sb->sb.s_flags |= SB_FLAG_NODIRTY;

    /* XXX */
    sb->sb.s_devnr = 0xffffaaaa;
    sb->sb.s_ops = &kernfs_sb_ops;
    sb->base = base;

    inode = kern_new_inode(sb, base->root);
    if (!inode)
        return ERR_PTR(-ENOMEM);

    superblock_add_inode(&sb->sb, &inode->inode);
    d_positiveize(info->root_dir, &inode->inode);
    dget(info->root_dir);
    return &sb->sb;
}

#define SYSFS_MAGIC 0x62656572

static int sysfs_statfs(struct statfs *buf, struct superblock *sb)
{
    buf->f_type = SYSFS_MAGIC;
    buf->f_bsize = PAGE_SIZE;
    buf->f_bavail = 0;
    buf->f_blocks = 0;
    buf->f_files = 0;
    memset(&buf->f_fsid, 0, sizeof(buf->f_fsid));
    buf->f_ffree = 0xffffffff;
    buf->f_namelen = NAME_MAX;
    buf->f_flags = 0;
    return 0;
}

static const struct super_ops kernfs_sb_ops = {
    .statfs = sysfs_statfs,
    .shutdown = sb_generic_shutdown,
    .free_inode = kernfs_free_inode,
};

/* in kobject.c */
void kobject_init_standard(void);

struct kernfs_base *sysfs_base;

static __init void sysfs_init(void)
{
    int st = fs_mount_add(sysfs_mount, FS_MOUNT_PSEUDO_FS, "sysfs");
    if (st < 0)
        pr_err("failed to register sysfs: %d\n", st);
    sysfs_base = kmalloc(sizeof(*sysfs_base), GFP_KERNEL);
    rwlock_init(&sysfs_base->lock);
    sysfs_base->next_ino = 2;
    sysfs_base->root = NULL;
    sysfs_base->root = kernfs_new_node(sysfs_base, "", NULL, S_IFDIR | 0555, NULL, NULL);
    kobject_init_standard();
}
