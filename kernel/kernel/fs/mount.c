/*
 * Copyright (c) 2024 - 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */

#include <stdio.h>
#include <sys/mount.h>

#include <onyx/compiler.h>
#include <onyx/cred.h>
#include <onyx/dentry.h>
#include <onyx/err.h>
#include <onyx/file.h>
#include <onyx/fs_mount.h>
#include <onyx/list.h>
#include <onyx/mm/slab.h>
#include <onyx/mount.h>
#include <onyx/namei.h>
#include <onyx/proc.h>
#include <onyx/rculist.h>
#include <onyx/rcupdate.h>
#include <onyx/seq_file.h>
#include <onyx/seqlock.h>
#include <onyx/user.h>
#include <onyx/vfs.h>

struct blockdev;
/* HACK! block.h is not C compatible */
int bdev_do_open(struct blockdev *bdev, bool exclusive);
void bdev_release(struct blockdev *bdev);
static inline struct blockdev *blkdev_get_dev(struct file *f)
{
    return (struct blockdev *) f->f_ino->i_helper;
}

#define MT_HASH_SIZE 32

static struct list_head mount_hashtable[MT_HASH_SIZE];
static struct list_head mp_hashtable[MT_HASH_SIZE];
static DEFINE_LIST(mount_list);

DEFINE_SEQLOCK(mount_lock);

static void mnt_init(struct mount *mnt, unsigned long flags)
{
    mnt->mnt_count = mnt->mnt_writecount = 0;
    mnt->mnt_flags = flags;
    mnt->mnt_point = mnt->mnt_root = NULL;
    mnt->mnt_sb = NULL;
    mnt->mnt_parent = NULL;
    INIT_LIST_HEAD(&mnt->mnt_submounts);
}

static unsigned int mnt_hashbucket(struct mount *mnt)
{
    return fnv_hash(&mnt->mnt_root, sizeof(void *)) & (MT_HASH_SIZE - 1);
}

static unsigned int mnt_mp_hashbucket(struct mount *mnt)
{
    return fnv_hash(&mnt->mnt_point, sizeof(void *)) & (MT_HASH_SIZE - 1);
}

static struct mount *mnt_find_by_mp(struct dentry *mountpoint)
{
    /* rcu_read_lock held */
    unsigned int bucket = fnv_hash(&mountpoint, sizeof(void *)) & (MT_HASH_SIZE - 1);
    list_for_every_rcu (&mp_hashtable[bucket])
    {
        struct mount *mnt = container_of(l, struct mount, mnt_mp_node);
        if (mnt->mnt_point == mountpoint)
            return mnt;
    }

    return NULL;
}

struct mount *mnt_traverse(struct dentry *mountpoint)
{
    /* All of this runs under rcu_read_lock. We use a seqlock to make sure we safely traverse
     * from one mountpoint to another. */
    unsigned int seq = 0;
    struct mount *mnt = NULL;
    rcu_read_lock();
    /* TODO: Traverse stacked mounts properly (i.e mount /tmp mount /tmp mount /tmp)*/

    do
    {
        if (mnt)
            mnt_put(mnt);
        mnt = NULL;
        seq = read_seqbegin(&mount_lock);
        mnt = mnt_find_by_mp(mountpoint);
        if (!mnt)
            break;
        mnt_get(mnt);

        smp_mb();
        if (mnt->mnt_flags & MNT_DOOMED)
        {
            mnt_put(mnt);
            mnt = NULL;
        }
    } while (read_seqretry(&mount_lock, seq));

    rcu_read_unlock();
    return mnt;
}

static struct blockdev *resolve_bdev(const char *source, struct fs_mount *fs)
{
    int ret = 0;
    if (fs->flags & FS_MOUNT_PSEUDO_FS)
    {
        // Pseudo fs's dont have a backing block device
        return NULL;
    }

    struct file *block_file = c_vfs_open(AT_FDCWD, source, O_RDWR | O_EXCL, 0);
    if (IS_ERR(block_file))
    {
        ret = PTR_ERR(block_file);
        goto err;
    }

    if (!S_ISBLK(block_file->f_ino->i_mode))
    {
        ret = -ENOTBLK;
        fd_put(block_file);
        goto err;
    }

    struct blockdev *bdev = blkdev_get_dev(block_file);
    if (bdev_do_open(bdev, false) < 0)
    {
        /* This shouldn't happen, but handle it anyway */
        ret = -EIO;
        fd_put(block_file);
        goto err;
    }

    fd_put(block_file);
    return bdev;
err:
    return (struct blockdev *) ERR_PTR(ret);
}

static struct superblock *fs_prepare_mount(struct dentry *root, struct blockdev *bdev,
                                           struct fs_mount *fs, unsigned long flags)
{
    struct vfs_mount_info info;
    info.bdev = bdev;
    info.mnt_flags = flags;
    info.root_dir = root;
    return fs->mount(&info);
}

static bool check_created_mnt(struct mount *mnt)
{
    if (WARN_ON(IS_ERR_OR_NULL(mnt->mnt_root)))
        return false;
    if (WARN_ON(d_is_negative(mnt->mnt_root)))
        return false;
    if (WARN_ON(IS_ERR_OR_NULL(mnt->mnt_sb)))
        return false;
    return true;
}

static int mnt_commit(struct mount *mnt, const char *target)
{
    /* Mounting on root is a special case. There, we just replace the fs root and don't need to set
     * flags on a dentry, etc. */
    if (strcmp(target, "/"))
    {
        struct path mountpoint;
        int err;

        err = path_openat(AT_FDCWD, target, 0, &mountpoint);
        if (err < 0)
            return err;

        if (dentry_is_dir(mnt->mnt_root) != dentry_is_dir(mountpoint.dentry))
        {
            /* mount(2) can actually mount files (for, e.g, bind mounts). What it cannot (or should
             * not) do is mount a file over a directory, or a directory over a file. Disallow
             * that. For most filesystems (for normal mounts), mnt_root is a directory, so
             * mountpoint also needs to be one. */
            path_put(&mountpoint);
            return -ENOTDIR;
        }

        /* Path reference gets dilluted into these two members */
        mnt->mnt_point = mountpoint.dentry;
        mnt->mnt_parent = mountpoint.mount;
    }
    else if (!(mnt->mnt_flags & MS_KERNMOUNT))
    {
        /* TODO: This is weird and complicated, given that our boot_root doesn't really match after
         * we chroot. In any case, mount on / should generally disallowed, apart from the first
         * mount of all. We don't handle this properly. */
        struct path p = {mnt->mnt_root, mnt};
        if (set_root(&p) < 0)
            return -EBUSY;
    }

    /* Register this mount on the table */
    write_seqlock(&mount_lock);

    list_add_tail(&mnt->mnt_mp_node, &mp_hashtable[mnt_mp_hashbucket(mnt)]);
    list_add_tail(&mnt->mnt_node, &mount_hashtable[mnt_hashbucket(mnt)]);
    list_add_tail(&mnt->mnt_namespace_node, &mount_list);

    if (mnt->mnt_parent)
        list_add_tail(&mnt->mnt_submount_node, &mnt->mnt_parent->mnt_submounts);

    /* Ref up for the mount root */
    dget(mnt->mnt_root);

    if (mnt->mnt_point)
        __atomic_or_fetch(&mnt->mnt_point->d_flags, DENTRY_FLAG_MOUNTPOINT, __ATOMIC_RELEASE);

    write_sequnlock(&mount_lock);

    return 0;
}

static bool mnt_rdonly(struct mount *mnt)
{
    struct superblock *sb = mnt->mnt_sb;

    return (READ_ONCE(mnt->mnt_flags) & MNT_READONLY) || sb_rdonly(sb);
}

static bool mnt_may_write(struct mount *mnt)
{
    struct superblock *sb = mnt->mnt_sb;

    if (READ_ONCE(sb->s_remount_ro_pending))
        return false;
    return !mnt_rdonly(mnt);
}

int mnt_get_write_access(struct mount *mnt)
{
    /* Increment the mnt_writecount first, before we check for RO, etc */
    __atomic_add_fetch(&mnt->mnt_writecount, 1, __ATOMIC_RELAXED);
    /* This pairs with read-only marking code, and makes sure the writecount store is visible before
     * our WRITE_HOLD reads */
    smp_mb();

    /* If MNT_WRITE_HOLD is set, someone is modifying the writeability of this mount/superblock. In
     * such a case, wait until the operation is finished. */
    while (READ_ONCE(mnt->mnt_flags) & MNT_WRITE_HOLD)
        cpu_relax();

    /* Order the WRITE_HOLD reads against this READONLY read, otherwise we could observe stale state
     */
    smp_rmb();
    if (!mnt_may_write(mnt))
    {
        __atomic_sub_fetch(&mnt->mnt_writecount, 1, __ATOMIC_RELAXED);
        return -EROFS;
    }

    return 0;
}

static int mnt_hold_writers(struct mount *mnt)
{
    mnt->mnt_flags |= MNT_WRITE_HOLD;
    /* This memory barriers pairs with the smp_mb() in mnt_get_write_access. If someone observes our
     * write hold, we will have observed their writecount bump. */
    smp_mb();

    if (READ_ONCE(mnt->mnt_writecount) > 0)
        return -EBUSY;

    return 0;
}

static int sb_start_ro(struct superblock *sb)
{
    /* sb->s_lock held */
    struct mount *mnt;
    int err = 0;

    list_for_each_entry (mnt, &sb->s_mounts, mnt_sb_node)
    {
        err = mnt_hold_writers(mnt);
        if (err)
        {
            /* Mount has writers. Shame. Back out. */
            goto out;
        }
    }

    WRITE_ONCE(sb->s_remount_ro_pending, 1);
    /* This barrier pairs against the one in mnt_get_write_access. If it observes MNT_WRITE_HOLD
     * clear, it will also observe s_remount_ro_pending. */
    smp_wmb();
out:
    list_for_each_entry (mnt, &sb->s_mounts, mnt_sb_node)
        mnt->mnt_flags &= ~MNT_WRITE_HOLD;
    return err;
}

static void sb_end_ro(struct superblock *sb)
{
    /* Make sure precending stores are observed in mnt_get_write_access, i.e s_flags changes */
    smp_wmb();
    WRITE_ONCE(sb->s_remount_ro_pending, 0);
}

void mnt_put_write(struct mount *mnt)
{
    __atomic_sub_fetch(&mnt->mnt_writecount, 1, __ATOMIC_RELAXED);
}

static bool kill_sb(struct mount *mount, struct superblock *sb);

static void rewind_super_mnt(struct mount *mnt)
{
    struct superblock *sb = mnt->mnt_sb;
    bool sb_dead;

    /* kill_sb expects the mount to hold a ref in mnt_root, which it never took. */
    dget(mnt->mnt_root);
    sb_dead = kill_sb(mnt, sb);

    /* This superblock must not have been exposed to something that could have taken a ref (another
     * mount). */
    WARN_ON(!sb_dead);
}

static struct mount *do_mount_internal(const char *source, const char *target, struct fs_mount *fs,
                                       unsigned long mnt_flags, unsigned int sb_flags,
                                       const void *data)
{
    struct blockdev *bdev = NULL;
    struct dentry *root_dentry;
    struct mount *mnt;
    bool super_registered = false;
    int ret = -ENODEV;

    bdev = resolve_bdev(source, fs);
    if (IS_ERR(bdev))
        return (void *) bdev;

    ret = -ENOMEM;
    mnt = kmalloc(sizeof(*mnt), GFP_KERNEL);
    if (!mnt)
        goto out;
    mnt_init(mnt, mnt_flags);

    root_dentry = dentry_create("", NULL, NULL, DENTRY_FLAG_MOUNT_ROOT | DENTRY_FLAG_NEGATIVE);
    if (!root_dentry)
        goto out2;

    dget(root_dentry);
    mnt->mnt_sb = fs_prepare_mount(root_dentry, bdev, fs, mnt_flags);
    if (IS_ERR(mnt->mnt_sb))
    {
        ret = PTR_ERR(mnt->mnt_sb);
        mnt->mnt_sb = NULL;
        goto out3;
    }

    mnt->mnt_sb->s_root = root_dentry;
    super_lock(mnt->mnt_sb);
    list_add_tail(&mnt->mnt_sb_node, &mnt->mnt_sb->s_mounts);
    register_super(mnt->mnt_sb);
    super_registered = true;
    super_unlock(mnt->mnt_sb);
    bdev = NULL;
    mnt->mnt_root = root_dentry;
    mnt->mnt_sb->s_type = fs;
    mnt->mnt_devname = source;
    root_dentry = NULL;

    WARN_ON(!sb_check_callbacks(mnt->mnt_sb));

    if (!check_created_mnt(mnt))
    {
        ret = -EIO;
        goto out3;
    }

    ret = mnt_commit(mnt, target);
    if (ret == 0)
        return mnt;
out3:
    if (root_dentry)
        dput(root_dentry);
    if (super_registered)
        rewind_super_mnt(mnt);
out2:
    if (mnt)
        kfree(mnt);
out:
    if (bdev)
        bdev_release(bdev);
    return ERR_PTR(ret);
}

struct mount *kern_mount(struct fs_mount *fs)
{
    return do_mount_internal(fs->name, "/", fs, MS_KERNMOUNT, MS_KERNMOUNT, NULL);
}

static int do_remount_sb(struct superblock *sb, unsigned int sb_flags)
{
    /* Superblock write-locked. Do the actual remount for the super, and don't forget to deal with
     * any mount BS that we may need. */
    bool rdonly = sb_rdonly(sb);
    int err = 0;

    if (!rdonly && sb_flags & SB_RDONLY)
    {
        /* Remounting read-only. Make sure we hold every mount properly */
        err = sb_start_ro(sb);
        if (err)
            return err;
        if (READ_ONCE(sb->s_orphan_count) > 0)
        {
            pr_warn("super: cannot remount read-only: %lu orphans outstanding\n",
                    sb->s_orphan_count);
            err = -EBUSY;
            goto err;
        }
    }

    if (sb->s_ops->reconfigure)
    {
        err = sb->s_ops->reconfigure(sb, sb_flags);
        if (err)
        {
            pr_warn("super: superblock reconfigure (for filesystem %s) failed: %d\n",
                    sb->s_type->name, err);
            goto err;
        }
    }

    WRITE_ONCE(sb->s_flags, (READ_ONCE(sb->s_flags) & SB_INTERNAL_FLAGS) | sb_flags);

err:
    sb_end_ro(sb);
    return err;
}

static struct mount *do_remount(const char *target, unsigned int sb_flags, unsigned long mnt_flags,
                                unsigned long keep_mnt, const void *data)
{
    struct path path;
    struct mount *mnt;
    struct superblock *sb;
    int err;

    err = path_openat(AT_FDCWD, target, 0, &path);
    if (err)
        return ERR_PTR(err);

    mnt = path.mount;
    if (path.dentry != mnt->mnt_root)
    {
        /* Not the root, error out */
        err = -EINVAL;
        goto out;
    }

    /* Grab the sb (from the mount) and do the actual sb remount. We use s_lock to serialize against
     * other changes. */
    sb = mnt->mnt_sb;
    rw_lock_write(&sb->s_lock);
    err = do_remount_sb(sb, sb_flags);
    if (!err)
        WRITE_ONCE(mnt->mnt_flags,
                   (mnt->mnt_flags & (MNT_DOOMED | MNT_WRITE_HOLD | keep_mnt)) | mnt_flags);
    rw_unlock_write(&sb->s_lock);

out:
    path_put(&path);
    return err ? ERR_PTR(err) : mnt;
}

#define VALID_MOUNT_FLAGS                                                                \
    (MS_RDONLY | MS_NODEV | MS_NOSUID | MS_SILENT | MS_RELATIME | MS_REMOUNT | MS_BIND | \
     MS_STRICTATIME | MS_NOATIME)

/* These flags have the same bits internally as in the argument */
#define SAME_FLAGS_MASK \
    (MNT_STRICTATIME | MNT_NOATIME | MNT_NODIRATIME | MNT_READONLY | MNT_NODEV | MNT_NOSUID)

static unsigned long translate_mount_flags(unsigned long flags)
{
    unsigned long mflags = flags & SAME_FLAGS_MASK;

    return mflags;
}

static struct mount *do_bind_mount(const char *source, const char *target, unsigned int sb_flags,
                                   unsigned long mnt_flags, const void *data)
{
    struct mount *mnt;
    struct path path;
    int err;

    err = path_openat(AT_FDCWD, source, 0, &path);
    if (err)
        return ERR_PTR(err);

    err = -ENOMEM;
    mnt = kmalloc(sizeof(*mnt), GFP_KERNEL);
    if (!mnt)
        goto out;
    mnt_init(mnt, mnt_flags);

    mnt->mnt_sb = path.mount->mnt_sb;
    super_lock(mnt->mnt_sb);
    super_get(mnt->mnt_sb);
    list_add_tail(&mnt->mnt_sb_node, &mnt->mnt_sb->s_mounts);
    super_unlock(mnt->mnt_sb);
    mnt->mnt_root = path.dentry;
    mnt->mnt_devname = source;

    WARN_ON(!sb_check_callbacks(mnt->mnt_sb));

    if (!check_created_mnt(mnt))
    {
        err = -EIO;
        goto out2;
    }

    err = mnt_commit(mnt, target);
    if (err == 0)
    {
        /* mnt_commit() took its ref to mnt_root, so we can drop path now. */
        path_put(&path);
        return mnt;
    }
out2:
    super_lock(mnt->mnt_sb);
    list_remove(&mnt->mnt_sb_node);
    /* Parent mount (which is still around, we hold a reference to it) is still alive, so this
     * cannot be the last reference. */
    WARN_ON(super_put(mnt->mnt_sb));
    super_unlock(mnt->mnt_sb);
    kfree(mnt);
out:
    path_put(&path);
    return ERR_PTR(err);
}

int do_mount(const char *source, const char *target, const char *fstype, unsigned long flags,
             const void *data)
{
    struct fs_mount *fs = NULL;
    struct mount *mnt;
    unsigned long mnt_flags;
    unsigned int sb_flags;

    /* Find the fstype's handler */
    if (fstype)
        fs = fs_mount_get(fstype);

    if (flags & ~VALID_MOUNT_FLAGS)
    {
        pr_warn_once("mount: unknown flags %lx mounting %s (%s)\n", flags & ~VALID_MOUNT_FLAGS,
                     source, fstype);
        return -EINVAL;
    }

    mnt_flags = translate_mount_flags(flags);
    sb_flags = flags & (SB_RDONLY | SB_SILENT);

    if ((flags & (MS_REMOUNT | MS_BIND)) == MS_REMOUNT)
    {
        unsigned long keep = 0;
#define MS_ATIME_MASK (MS_NOATIME | MS_NODIRATIME | MS_RELATIME | MS_STRICTATIME)
        /* Keep the old atime if no one specified a new one. */
        if ((flags & MS_ATIME_MASK) == 0)
            keep = MS_ATIME_MASK;
        mnt = do_remount(target, sb_flags, mnt_flags, keep, data);
    }
    else if ((flags & (MS_REMOUNT | MS_BIND)) == (MS_BIND))
        mnt = do_bind_mount(source, target, sb_flags, mnt_flags, data);
    else
    {
        if (!fs)
            return -ENODEV;
        mnt = do_mount_internal(source, target, fs, mnt_flags, sb_flags, data);
    }
    if (IS_ERR(mnt))
        return PTR_ERR(mnt);
    return 0;
}

int sys_mount(const char *usource, const char *utarget, const char *ufilesystemtype,
              unsigned long mountflags, const void *data)
{
    const char *source = NULL;
    const char *target = NULL;
    const char *filesystemtype = NULL;
    int ret = 0;

    if (!is_root_user())
        return -EPERM;

    source = strcpy_from_user(usource);
    if (!source)
    {
        ret = -errno;
        goto out;
    }

    target = strcpy_from_user(utarget);
    if (!target)
    {
        ret = -errno;
        goto out;
    }

    if (ufilesystemtype != NULL)
    {
        filesystemtype = strcpy_from_user(ufilesystemtype);
        if (!filesystemtype)
        {
            ret = -errno;
            goto out;
        }
    }

    ret = do_mount(source, target, filesystemtype, mountflags, data);
    if (ret == 0)
        source = NULL;
out:
    if (target)
        free((void *) target);
    if (filesystemtype)
        free((void *) filesystemtype);
    return ret;
}

/* HACK */
#define LOOKUP_NOFOLLOW                (1 << 0)
#define LOOKUP_FAIL_IF_LINK            (1 << 1)
#define LOOKUP_MUST_BE_DIR             (1 << 2)
#define LOOKUP_INTERNAL_TRAILING_SLASH (1 << 3)
#define LOOKUP_EMPTY_PATH              (1 << 4)
#define LOOKUP_DONT_DO_LAST_NAME       (1 << 5)
#define LOOKUP_INTERNAL_SAW_LAST_NAME  (1U << 31)

static bool attempt_disconnect(struct mount *mount)
{
    bool ok = false;
    write_seqlock(&mount_lock);
    /* No one can grab a reference to a mount while we hold mount_lock. As such, checking the refs
     * here is mostly safe. Note that we can spuriouly see a ref-up here, but that's not _really_ a
     * problem. We expect a mnt_count of 1 for the struct path we hold. */
    smp_mb();
    if (mount->mnt_count == 1)
    {
        struct dentry *mp = mount->mnt_point;
        list_remove(&mount->mnt_mp_node);
        list_remove(&mount->mnt_node);
        list_remove(&mount->mnt_namespace_node);
        if (mount->mnt_parent)
        {
            list_remove(&mount->mnt_submount_node);
            mnt_put(mount->mnt_parent);
        }

        ok = true;

        /* Check if we have nothing mounted at mp anymore. If so, unset DENTRY_FLAG_MOUNTPOINT.
         * There's no race because MOUNTPOINT is only set while holding mount_lock in write mode. */
        if (!mnt_find_by_mp(mp))
            __atomic_and_fetch(&mp->d_flags, ~DENTRY_FLAG_MOUNTPOINT, __ATOMIC_RELEASE);
        mount->mnt_flags |= MNT_DOOMED;
    }

    write_sequnlock(&mount_lock);
    return ok;
}

static bool kill_sb(struct mount *mount, struct superblock *sb)
{
    bool sb_dead;

    super_lock(sb);
    list_remove(&mount->mnt_sb_node);
    sb_dead = super_put(sb);

    /* If we were holding the last reference to the superblock, lets start sb killing procedures.
     * Call ->umount(), then shrink the subtree. mnt_root should have a refcount of 1 at this point.
     */
    if (sb_dead)
    {
        sb->s_flags |= SB_FLAG_DEAD;
        if (sb->s_ops->umount)
            sb->s_ops->umount(mount);
    }

    dentry_shrink_subtree(mount->mnt_root);

    /* mnt_point may not be initialized yet/anymore if the mount was detached (or never attached
     * successfully) */
    if (mount->mnt_point)
        dput(mount->mnt_point);

    /* Finally, put our root */
    dput(mount->mnt_root);

    super_unlock(sb);
    /* Now shutdown the superblock */
    if (sb_dead)
        sb_shutdown(sb);
    return sb_dead;
}

static int do_umount_path(struct path *path, int flags)
{
    struct mount *mount = path->mount;
    int err = -EINVAL;

    /* Check if the path given is actually a mountpoint */
    if (path->mount->mnt_root != path->dentry)
        goto out_put_path;

    err = -EBUSY;
    if (!attempt_disconnect(mount))
        goto out_put_path;

    /* Mount was disconnected. No one should hold a reference to one of this mount's dentries after
     * this. */
    path_put(path);
    kill_sb(mount, mount->mnt_sb);
    kfree_rcu(mount, mnt_rcu);
    return 0;
out_put_path:
    path_put(path);
    return err;
}

int sys_umount2(const char *utarget, int flags)
{
    int err = -EINVAL;
    const char *target;

    if (!is_root_user())
        return -EPERM;

    target = strcpy_from_user(utarget);
    if (!target)
        return -errno;
    if (flags & ~UMOUNT_NOFOLLOW)
        goto out;

    struct path path;
    err = path_openat(AT_FDCWD, target, (flags & UMOUNT_NOFOLLOW ? LOOKUP_NOFOLLOW : 0), &path);
    if (err < 0)
        goto out;

    err = do_umount_path(&path, flags);
out:
    free((void *) target);
    return err;
}

static void *mounts_seq_start(struct seq_file *m, off_t *off)
{
    read_seqlock_excl(&mount_lock);
    return seq_list_start(&mount_list, *off);
}

static void *mounts_seq_next(struct seq_file *m, void *ptr, off_t *off)
{
    return seq_list_next(ptr, &mount_list, off);
}

#define ARRAY_SIZE(arr) (sizeof(arr) / sizeof((arr)[0]))

static void mounts_print_flags(struct seq_file *m, struct mount *mnt)
{
    unsigned int flags = READ_ONCE(mnt->mnt_flags);
    unsigned int i;

    // clang-format off
    static const struct
    {
        unsigned int flag;
        const char *name;
    } mnt_flags[] = {
        {MNT_NOATIME, "noatime"},
        {MNT_STRICTATIME, "strictatime"},
        {MNT_NODIRATIME, "nodiratime"},
        {MNT_NODEV, "nodev"},
        {MNT_NOSUID, "nosuid"},
    };
    // clang-format on

    seq_puts(m, mnt_rdonly(mnt) ? "ro" : "rw");

    for (i = 0; i < ARRAY_SIZE(mnt_flags); i++)
    {
        if (flags & mnt_flags[i].flag)
        {
            seq_putc(m, ',');
            seq_puts(m, mnt_flags[i].name);
        }
    }

    if (!(flags & (MNT_NOATIME | MNT_STRICTATIME | MNT_NODIRATIME)))
        seq_puts(m, ",relatime");
}

static int mounts_seq_show(struct seq_file *m, void *ptr)
{
    struct mount *mnt = list_entry(ptr, struct mount, mnt_namespace_node);
    struct path p = {.dentry = mnt->mnt_root, .mount = mnt};
    int err;

    seq_printf(m, "%s ", mnt->mnt_devname);
    err = seq_d_path_under_root(m, &p, NULL);
    if (err)
        return err;
    seq_printf(m, " %s ", mnt->mnt_sb->s_type->name);
    mounts_print_flags(m, mnt);
    seq_printf(m, " 0 0");
    seq_putc(m, '\n');
    return 0;
}

static void mounts_seq_stop(struct seq_file *m, void *ptr)
{
    read_sequnlock_excl(&mount_lock);
}

static const struct seq_operations mounts_seq_ops = {
    .start = mounts_seq_start,
    .next = mounts_seq_next,
    .show = mounts_seq_show,
    .stop = mounts_seq_stop,
};

static int mounts_open(struct file *filp)
{
    return seq_open(filp, &mounts_seq_ops);
}

const struct proc_file_ops mounts_proc_ops = {
    .open = mounts_open,
    .release = seq_release,
    .read_iter = seq_read_iter,
};

static __init void mount_init(void)
{
    for (int i = 0; i < MT_HASH_SIZE; i++)
    {
        INIT_LIST_HEAD(&mount_hashtable[i]);
        INIT_LIST_HEAD(&mp_hashtable[i]);
    }

    procfs_add_entry("mounts", 0444, NULL, &mounts_proc_ops);
}
