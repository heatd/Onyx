#ifndef _LINUX_SYSFS_H
#define _LINUX_SYSFS_H

#include <linux/compiler.h>
#include <linux/stat.h>
#include <linux/stringify.h>
#include <linux/types.h>

struct file;
struct kobject;

struct attribute {
	const char *name;
	umode_t mode;
};

struct bin_attribute {
	struct attribute attr;
	size_t size;
#ifdef __cplusplus
	void *priv;
#else
	void *private;
#endif
	ssize_t (*read)(struct file *, struct kobject *, const struct bin_attribute *, char *,
			loff_t, size_t);
	ssize_t (*write)(struct file *, struct kobject *, const struct bin_attribute *, char *,
			 loff_t, size_t);
};

struct attribute_group {
	const char *name;
	umode_t (*is_visible)(struct kobject *, struct attribute *, int);
	union {
		struct attribute	**attrs;
		const struct attribute	*const *attrs_const;
	};
	const struct bin_attribute	*const *bin_attrs;
};

#define __ATTR(_name, _mode, _show, _store) {				\
	.attr = { .name = __stringify(_name), .mode = (_mode) },	\
	.show = _show,							\
	.store = _store,						\
}

#define __ATTR_RO(_name) {						\
	.attr = { .name = __stringify(_name), .mode = 0444 },		\
	.show = _name##_show,						\
}

#define __ATTR_RW(_name) __ATTR(_name, 0644, _name##_show, _name##_store)

struct sysfs_ops {
	ssize_t	(*show)(struct kobject *, struct attribute *, char *);
	ssize_t	(*store)(struct kobject *, struct attribute *, const char *, size_t);
};

#define sysfs_create_link(...) (0)
#define sysfs_remove_link(...) do { } while (0)

__printf(2, 3) int sysfs_emit(char *buf, const char *fmt, ...);
int sysfs_create_group(struct kobject *kobj, const struct attribute_group *group);

#endif
