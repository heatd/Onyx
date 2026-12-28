#ifndef _LINUX_KOBJECT_H
#define _LINUX_KOBJECT_H

#include <linux/sysfs.h>
#include <onyx/ref.h>
#include <stddef.h>

#define __SYSFS_FUNCTION_ALTERNATIVE(MEMBERS...) union { MEMBERS }

struct kobj_attribute
{
	struct attribute attr;
	__SYSFS_FUNCTION_ALTERNATIVE(
		ssize_t (*show)(struct kobject *kobj, struct kobj_attribute *attr, char *buf);
		ssize_t (*show_const)(struct kobject *kobj, const struct kobj_attribute *attr,
				      char *buf);
	);
	__SYSFS_FUNCTION_ALTERNATIVE(
		ssize_t (*store)(struct kobject *kobj, struct kobj_attribute *attr,
				 const char *buf, size_t count);
		ssize_t (*store_const)(struct kobject *kobj, const struct kobj_attribute *attr,
				       const char *buf, size_t count);
	);
};

#define __KOBJ_ATTR_SHOW_STORE(_show, _store)						\
	.show		= _Generic(_show,						\
			  __kobj_show_handler_const * : (void *)_show,			\
			  default : _show						\
	),										\
	.store		= _Generic(_store,						\
			  __kobj_store_handler_const * : (void *)_store,		\
			  default : _store						\
	),										\

#define __KOBJ_ATTR(_name, _mode, _show, _store) {			\
	.attr	= { .name = __stringify(_name),				\
		    .mode = (_mode) },		\
	__KOBJ_ATTR_SHOW_STORE(_show, _store)				\
}

#define __KOBJ_ATTR_RO_MODE(_name, _mode)				\
	__KOBJ_ATTR(_name, _mode, _name##_show, NULL)

#define __KOBJ_ATTR_RO(_name)						\
	__KOBJ_ATTR_RO_MODE(_name, 0444)

#define __KOBJ_ATTR_RW_MODE(_name, _mode)				\
	__KOBJ_ATTR(_name, _mode, _name##_show, _name##_store)

#define __KOBJ_ATTR_WO(_name)						\
	__KOBJ_ATTR(_name, 0200, NULL, _name##_store)

#define __KOBJ_ATTR_RW(_name)						\
	__KOBJ_ATTR(_name, 0644, _name##_show, _name##_store)

typedef ssize_t __kobj_show_handler_const(struct kobject *kobj, const struct kobj_attribute *attr,
					  char *buf);
typedef ssize_t __kobj_store_handler_const(struct kobject *kobj, const struct kobj_attribute *attr,
					   const char *buf, size_t count);


struct kobj_type {
	void (*release)(struct kobject *);
	const struct sysfs_ops *sysfs_ops;
};

struct kernfs_node;

struct kobject {
	refcount_t ref;
	const char *name;
	struct list_head entry;
	struct kobject *parent;
	const struct kobj_type *ktype;
	struct kernfs_node *node;
};

static inline struct kobject *kobject_get(struct kobject *kobj)
{
	if (kobj)
		refcount_inc(&kobj->ref);
	return kobj;
}

void __kobject_put(struct kobject *kobj);

static inline void kobject_put(struct kobject *kobj)
{
	if (refcount_dec_and_test(&kobj->ref))
		__kobject_put(kobj);
}

extern struct kobject *kernel_kobj;
struct kobject *kobject_create_and_add(const char *name, struct kobject *parent);
void kobject_init(struct kobject *kobj, const struct kobj_type *ktype);

enum kobject_action {
	KOBJ_ADD,
	KOBJ_REMOVE,
	KOBJ_CHANGE,
	KOBJ_MOVE,
	KOBJ_ONLINE,
	KOBJ_OFFLINE,
	KOBJ_BIND,
	KOBJ_UNBIND,
};

/* No uevents yet */
static inline int kobject_uevent_env(struct kobject *kobj, enum kobject_action action,
				     char *envp[])
{
	return 0;
}

#endif
