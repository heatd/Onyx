/*
 * Copyright (c) 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#define pr_fmt(fmt) "kernfs: " fmt
#include "kernfs.h"

#include <stdio.h>

#include <onyx/fs_mount.h>
#include <onyx/libfs.h>
#include <onyx/mm/slab.h>
#include <onyx/seq_file.h>
#include <onyx/vfs.h>

#include <linux/kobject.h>

struct kernfs_node *kernfs_new_node(struct kernfs_base *base, const char *name,
                                    struct kernfs_node *parent, mode_t mode, void *priv,
                                    const struct kernfs_ops *kops)
{
    struct kernfs_node *node;

    node = kmalloc(sizeof(*node), GFP_KERNEL);
    if (!node)
        return NULL;

    rw_lock_write(&base->lock);
    if (!parent)
        parent = base->root;
    node->name = strdup(name);
    if (!node->name)
        goto err_free;
    node->ino = __atomic_fetch_add(&base->next_ino, 1, __ATOMIC_RELAXED);
    node->ref = REFCOUNT_INIT(1);
    node->active = REFCOUNT_INIT(0);
    node->mode = mode;
    node->priv = priv;
    node->ops = kops;
    spin_lock_init(&node->lock);
    node->parent = parent;

    if (parent)
    {
        kernfs_get(parent);
        list_add_tail(&node->node, &parent->children);
        if (S_ISDIR(mode))
            parent->nlink++;
        parent->version++;
    }

    if (S_ISDIR(mode))
    {
        INIT_LIST_HEAD(&node->children);
        node->version = 0;
        node->nlink = 2;
    }
    rw_unlock_write(&base->lock);
    return node;
err_free:
    rw_unlock_write(&base->lock);
    kfree(node);
    return NULL;
}

void kernfs_delete(struct kernfs_node *node)
{
    WARN_ON(!list_is_empty(&node->node));
    pr_warn("deleted %s\n", node->name);
    kfree((void *) node->name);
    kfree(node);
}

static int kernfs_stat(struct stat *buf, const struct path *path)
{
    default_stat(buf, path);
    buf->st_nlink = KERNFS_INODE(path->dentry->d_inode)->node->nlink;
    return 0;
}

static char *kernfs_readlink(struct dentry *dentry)
{
#if 0
    struct procfs_entry *entry = I_PROC_ENTRY(dentry->d_inode);
    if (entry->ops->readlink)
        return entry->ops->readlink(dentry);
    WARN_ON(1);
    return ERR_PTR(-EIO);
#endif
    return ERR_PTR(-EIO);
}

static struct kernfs_base *kernfs_base(struct kernfs_inode *ino)
{
    return sysfs_base;
}

static struct kernfs_inode *kern_iget(struct kernfs_super *sb, struct kernfs_node *node)
{
    struct kernfs_inode *new;
    struct inode *ino;

    /* We're likely to be visiting this inode for the first time, so pre-allocate it outside of
     * locks. */
    new = kern_new_inode(sb, node);
    if (!new)
        return ERR_PTR(-ENOMEM);

    ino = superblock_find_inode(&sb->sb, node->ino);
    if (ino)
    {
        kernfs_free_inode(&new->inode);
        kfree(new);
        return KERNFS_INODE(ino);
    }

    superblock_add_inode_unlocked(&sb->sb, &new->inode);
    return new;
}

static int kernfs_revalidate(struct dentry *dentry, unsigned int flags)
{
    struct kernfs_inode *parent_ino, *ino;
    struct kernfs_base *base;
    struct kernfs_super *sb;
    int ret;

    /* No parent? we're the root. always valid. */
    if (!dentry->d_parent)
        return 1;

    parent_ino = (struct kernfs_inode *) dentry->d_parent->d_inode;
    sb = (struct kernfs_super *) parent_ino->inode.i_sb;
    base = sb->base;

    if (d_is_negative(dentry))
    {
        ret = 1;
        rw_lock_read(&base->lock);
        /* If the version number doesn't match, the negative dentry is possibly stale. */
        if (parent_ino->node->version != dentry->d_private)
            ret = 0;
        rw_unlock_read(&base->lock);
        return ret;
    }

    rw_lock_read(&base->lock);
    ino = (struct kernfs_inode *) dentry->d_inode;

    pr_warn("node: %x\n", refcount_read(&ino->node->active));
    ret = 1;
    if (kernfs_dead(ino->node))
        ret = 0;
    rw_unlock_read(&base->lock);
    return ret;
}

const struct dentry_operations kernfs_dops = {
    .d_revalidate = kernfs_revalidate,
};

static int kernfs_open(struct dentry *dir, const char *name, struct dentry *dentry)
{
    struct kernfs_inode *parent = KERNFS_INODE(dir->d_inode), *ino;
    struct kernfs_base *base = kernfs_base(parent);
    struct kernfs_node *node;
    int err = -ENOENT;

    rw_lock_read(&base->lock);
    list_for_each_entry (node, &parent->node->children, node)
    {
        if (!strcmp(name, node->name))
        {
            ino = kern_iget((struct kernfs_super *) parent->inode.i_sb, node);
            if (IS_ERR(ino))
            {
                err = PTR_ERR(ino);
                goto out;
            }
            dentry->d_ops = &kernfs_dops;
            d_finish_lookup(dentry, &ino->inode);
            rw_unlock_read(&base->lock);
            return 0;
        }
    }
out:
    rw_unlock_read(&base->lock);
    return err;
}

static int kernfs_ftruncate(size_t length, struct file *filp)
{
    /* We need to pretend this worked, in case someone does open(O_TRUNC) (which is particularly
     * common from the shell, e.g echo 1 > /sys/kernel/whatever/attr). */
    return 0;
}

static struct inode *kernfs_mkdir(struct dentry *dentry, mode_t mode, struct dentry *dir)
{
    struct kernfs_inode *parent = KERNFS_INODE(dir->d_inode);
    struct kernfs_base *base = kernfs_base(parent);

    if (base->root->ops->mkdir)
    {
        struct inode *ino;
        rw_lock_write(&base->lock);
        ino = base->root->ops->mkdir(parent->node, dentry->d_name, mode);
        rw_unlock_write(&base->lock);
        return ino;
    }
    return ERR_PTR(EPERM);
}

static int kernfs_unlink(const char *name, int flags, struct dentry *dir)
{
    struct kernfs_inode *parent = KERNFS_INODE(dir->d_inode);
    struct kernfs_base *base = kernfs_base(parent);

    if (base->root->ops->unlink) {
        int result;
        rw_lock_write(&base->lock);
        result = base->root->ops->unlink(parent->node, name, flags);
        rw_unlock_write(&base->lock);
        return result;
    }
    return -EROFS;
}

static const struct inode_operations kernfs_ino_ops = {
    .open = kernfs_open,
    .stat = kernfs_stat,
    .readlink = kernfs_readlink,
    .ftruncate = kernfs_ftruncate,
    .creat = libfs_no_creat,
    .mkdir = kernfs_mkdir,
    .link = libfs_no_link,
    .symlink = libfs_no_symlink,
    .mknod = libfs_no_mknod,
    .unlink = kernfs_unlink,
};

static int kernfs_on_open(struct file *filp)
{
    struct kernfs_node *node = KERNFS_INODE(filp->f_ino)->node;
    int err;
    if (!S_ISREG(node->mode))
        return 0;
    if (node->ops->seq_show)
    {
        err = single_open(filp, node->ops->seq_show, node);
        if (err)
            return err;
    }
    return 0;
}

static void kernfs_release(struct file *filp)
{
    if (filp->private_data)
        single_release(filp);
}

static ssize_t kernfs_read_iter(struct file *filp, size_t offset, struct iovec_iter *iter,
                                unsigned int flags)
{
    struct kernfs_node *node = KERNFS_INODE(filp->f_ino)->node;
    if (node->ops->seq_show)
        return seq_read_iter(filp, offset, iter, flags);
    return -EIO;
}

static ssize_t kernfs_write_iter(struct file *filp, size_t offset, struct iovec_iter *iter,
                                 unsigned int flags)
{
    struct kernfs_node *node = KERNFS_INODE(filp->f_ino)->node;
    ssize_t ret;
    size_t len;
    char *buf;

    if (!node->ops->write)
        return -EIO;

    len = min(iovec_iter_bytes(iter), PAGE_SIZE);
    buf = kmalloc(len + 1, GFP_KERNEL);
    if (!buf)
        return -ENOMEM;

    ret = -EFAULT;
    if (copy_from_iter(iter, buf, len) != (ssize_t) len)
        goto out;
    buf[len] = '\0';

    ret = node->ops->write(node, buf, len, offset);
out:
    kfree(buf);
    return ret;
}

static off_t kernfs_getdirent(struct dirent *buf, off_t off, struct file *file)
{
    struct kernfs_inode *ino = KERNFS_INODE(file->f_ino);
    struct kernfs_base *base = kernfs_base(ino);
    struct kernfs_node *node;
    off_t ret = off + 1;

    rw_lock_read(&base->lock);

    if (off < 2)
    {
        ret = libfs_put_dots(buf, off, file->f_dentry);
        goto out;
    }

    off -= 2;
    list_for_each_entry (node, &ino->node->children, node)
    {
        if (!off--)
        {
            put_dir(node->name, ret - 1, node->ino, IFTODT(node->mode), buf);
            goto out;
        }
    }
    ret = 0;
out:
    rw_unlock_read(&base->lock);
    return ret;
}

static off_t kernfs_llseek(struct file *filp, off_t off, int whence)
{
    /* TODO: properly handle concurrent modification. */
    return generic_file_llseek(filp, off, whence);
}

static short kernfs_poll(void *poll_file, short events, struct file *node)
{
    struct kernfs_inode *inode = KERNFS_INODE(node->f_ino);
    struct kernfs_base *base = kernfs_base(inode);

    if (base->root->ops->poll)
        return base->root->ops->poll(poll_file, events, node);
    else
        return -ENOSYS;
}

static const struct file_ops kernfs_file_ops = {
    .on_open = kernfs_on_open,
    .read_iter = kernfs_read_iter,
    .write_iter = kernfs_write_iter,
    .release = kernfs_release,
    .llseek = kernfs_llseek,
    .getdirent = kernfs_getdirent,
    .poll = kernfs_poll,
};

struct kernfs_inode *kern_new_inode(struct kernfs_super *sb, struct kernfs_node *node)
{
    struct kernfs_inode *kino;
    struct inode *inode;

    kino = kmalloc(sizeof(*kino), GFP_KERNEL);
    if (!kino)
        return kino;
    inode = &kino->inode;
    if (inode_init(&kino->inode, true) < 0)
        goto err_free;

    inode->i_mode = node->mode;
    inode->i_uid = 0;
    inode->i_gid = 0;
    inode->i_sb = &sb->sb;
    inode->i_op = &kernfs_ino_ops;
    inode->i_fops = &kernfs_file_ops;
    inode->i_size = PAGE_SIZE;
    inode->i_inode = node->ino;
    inode->i_dev = sb->sb.s_devnr;
    inode->i_mtime = inode->i_ctime = inode->i_atime = clock_get_posix_time();
    if (S_ISDIR(inode->i_mode))
        inode->i_nlink = node->nlink;
    else
        inode->i_nlink = 1;
    kino->node = node;
    kernfs_get(node);
    return kino;
err_free:
    kfree(kino);
    return NULL;
}

void kernfs_free_inode(struct inode *inode)
{
    struct kernfs_inode *kino;

    kino = KERNFS_INODE(inode);
    kernfs_put(kino->node);
}
