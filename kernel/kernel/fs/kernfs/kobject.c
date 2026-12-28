/*
 * Copyright (c) 2026 Pedro Falcato
 * This file is part of Onyx, and is released under the terms of the GPLv2 License
 * check LICENSE at the root directory for more information
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <stdarg.h>

#include <onyx/err.h>
#include <onyx/mm/slab.h>
#include <onyx/page.h>

#include <linux/kobject.h>

#include "kernfs.h"

struct kobject *kernel_kobj;

static void dynamic_kobj_release(struct kobject *kobj)
{
    kfree(kobj);
}

static struct kobject *kobj_from_attr_node(struct kernfs_node *node)
{
    struct kernfs_node *parent = node->parent;

    DCHECK(parent);
    DCHECK(parent->priv);
    return parent->priv;
}

static ssize_t kobj_attr_show(struct kobject *kobj, struct attribute *attr, char *buf)
{
    struct kobj_attribute *kattr = container_of(attr, struct kobj_attribute, attr);
    int ret = -EIO;

    if (kattr->show)
        ret = kattr->show(kobj, kattr, buf);
    return ret;
}

static ssize_t kobj_attr_store(struct kobject *kobj, struct attribute *attr, const char *buf,
                               size_t len)
{
    struct kobj_attribute *kattr = container_of(attr, struct kobj_attribute, attr);
    int ret = -EIO;

    if (kattr->store)
        ret = kattr->store(kobj, kattr, buf, len);
    return ret;
}

static const struct sysfs_ops kobj_ops = {
    .show = kobj_attr_show,
    .store = kobj_attr_store,
};

static const struct kobj_type dynamic_kobj_ktype = {
    .release = dynamic_kobj_release,
    .sysfs_ops = &kobj_ops,
};

void kobject_init(struct kobject *kobj, const struct kobj_type *ktype)
{
    kobj->ktype = ktype;
    kobj->ref = REFCOUNT_INIT(1);
}

static int vkobject_add(struct kobject *kobj, struct kobject *parent, const char *fmt, va_list va)
{
    kobj->parent = parent;
    kobject_get(parent);
    kobj->name = kvasprintf(GFP_KERNEL, fmt, va);
    if (!kobj->name)
        return -ENOMEM;
    kobj->node = kernfs_new_node(sysfs_base, kobj->name, parent ? parent->node : NULL,
                                 S_IFDIR | 0755, NULL, NULL);
    if (!kobj->node)
        return -ENOMEM;
    kobj->node->priv = kobj;
    return 0;
}

int kobject_add(struct kobject *kobj, struct kobject *parent, const char *fmt, ...)
{
    va_list va;
    int err;

    va_start(va, fmt);
    err = vkobject_add(kobj, parent, fmt, va);
    va_end(va);
    return err;
}

void sysfs_remove_dir(struct kobject *kobj);

void __kobject_put(struct kobject *kobj)
{
    sysfs_remove_dir(kobj);
    kobj->ktype->release(kobj);
}

struct kobject *kobject_create_and_add(const char *name, struct kobject *parent)
{
    struct kobject *kobj;
    int err;

    kobj = kmalloc(sizeof(*kobj), GFP_KERNEL | __GFP_ZERO);
    if (!kobj)
        return NULL;
    kobject_init(kobj, &dynamic_kobj_ktype);
    err = kobject_add(kobj, parent, "%s", name);
    if (err)
    {
        pr_err("failed to create kobject: %d\n", err);
        kobject_put(kobj);
        kobj = NULL;
    }
    return kobj;
}

static int sysfs_seq_show(struct seq_file *m, void *ptr)
{
    struct kernfs_node *node = m->private;
    struct kobj_attribute *attr;
    struct kobject *obj;
    ssize_t ret = -EIO;
    size_t len;
    char *buf;

    obj = kobj_from_attr_node(node);
    attr = node->priv;
    DCHECK(attr);

    len = seq_get_buf(m, &buf);
    if (len < PAGE_SIZE)
    {
        seq_commit(m, -1);
        return 0;
    }

    if (attr->show_const)
        ret = attr->show_const(obj, attr, buf);
    if (ret < 0)
        return ret;
    seq_commit(m, ret);
    WARN_ON((unsigned long) ret > PAGE_SIZE);
    return 0;
}

static ssize_t sysfs_store(struct kernfs_node *node, const char *buf, size_t bytes, off_t off)
{
    struct kobj_attribute *attr;
    struct kobject *obj;
    ssize_t ret = -EIO;

    obj = kobj_from_attr_node(node);
    attr = node->priv;
    DCHECK(attr);

    if (attr->store_const)
        ret = attr->store_const(obj, attr, buf, bytes);
    return ret;
}

static const struct kernfs_ops sysfs_attr_ops = {
    .seq_show = sysfs_seq_show,
    .write = sysfs_store,
};

int sysfs_create_group(struct kobject *kobj, const struct attribute_group *group)
{
    const struct attribute *const *attrs = group->attrs_const;
    const struct attribute *attr;
    struct kernfs_node *node;

    /* not implemented yet */
    WARN_ON(group->bin_attrs);
    WARN_ON(group->name);
    WARN_ON(group->is_visible);

    /* kobject needs to have been properly added */
    if (WARN_ON(!kobj->node))
        return -EIO;

    for (attr = *attrs; attr; attrs++, attr = *attrs)
    {
        node = kernfs_new_node(sysfs_base, attr->name, kobj->node, attr->mode | S_IFREG,
                               (void *) attr, &sysfs_attr_ops);
        if (IS_ERR_OR_NULL(node))
            return IS_ERR(node) ? PTR_ERR(node) : -ENOMEM;
    }
    return 0;
}

void kobject_init_standard(void)
{
    kernel_kobj = kobject_create_and_add("kernel", NULL);
    CHECK(kernel_kobj);
}
