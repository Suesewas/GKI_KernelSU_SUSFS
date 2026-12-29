// SPDX-License-Identifier: GPL-2.0-only

#define pr_fmt(fmt) "kg_prop: " fmt

#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/gfp.h>
#include <linux/init.h>
#include <linux/jump_label.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/printk.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/task_work.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>

#include <linux/kg_prop.h>

#define KG_PROP_ABI	4
#define KG_PROP_MAX	1024
#define KG_PROP_LEN	128
#define KG_PROP_W	127
#define KG__STR(x)	#x
#define KG__XSTR(x)	KG__STR(x)
#define KG_APP_MIN	10000
#define KG_APP_MAX	19999
#define KG_USER_OFF	100000
#define KG_USER_MAX	999
#define KG_PROP_AREA	"/dev/__properties__/"
#define KG_REMAP_MAX	64
#define KG_PATH_MAX	256
#define KG_CMD_MAX	512

/*
 * key holds either a full uid (userid * KG_USER_OFF + appid), which matches
 * that one app in that one android user, or a bare appid (KG_APP_MIN..
 * KG_APP_MAX), which matches that app in every user. ABI 1 only ever wrote
 * bare appids, so ABI 1 commands keep their old meaning.
 *
 * A target ending in '/' matches by prefix: every path below it is rewritten
 * under redirect, which then has to end in '/' as well. The property area is
 * not a single file, so one such entry covers it instead of one entry per
 * context file.
 */
struct kg_prop_entry {
	u32 key;
	u32 tlen;
	char target[KG_PROP_LEN];
	char redirect[KG_PROP_LEN];
};

struct kg_prop_table {
	struct rcu_head rcu;
	int count;
	struct kg_prop_entry e[KG_PROP_MAX];
};

DEFINE_STATIC_KEY_FALSE(kg_prop_key);

static struct kg_prop_table __rcu *kg_prop_map;
static DEFINE_MUTEX(kg_prop_lock);
static bool kg_prop_sealed;

static bool kg_prop_is_dir(const struct kg_prop_entry *e)
{
	return e->tlen > 0 && e->target[e->tlen - 1] == '/';
}

struct filename *kg_prop_redirect(struct filename *name)
{
	struct kg_prop_table *t;
	struct filename *out;
	char buf[KG_PROP_LEN];
	const char *p;
	bool found = false;
	u32 uid, appid;
	size_t len;
	int i;

	if (!name || IS_ERR(name))
		return NULL;

	p = name->name;
	if (!p || p[0] != '/')
		return NULL;

	uid = from_kuid(&init_user_ns, current_uid());
	appid = uid % KG_USER_OFF;
	if (appid < KG_APP_MIN || appid > KG_APP_MAX)
		return NULL;

	len = strnlen(p, KG_PROP_LEN);
	if (len == 0 || len >= KG_PROP_LEN)
		return NULL;

	rcu_read_lock();
	t = rcu_dereference(kg_prop_map);
	if (t) {
		int exact = -1, wild = -1;

		for (i = 0; i < t->count; i++) {
			const struct kg_prop_entry *e = &t->e[i];
			bool is_exact, is_wild;

			is_exact = e->key == uid;
			is_wild = e->key == appid;
			if (!is_exact && !is_wild)
				continue;
			if (kg_prop_is_dir(e)) {
				if (len <= e->tlen)
					continue;
				if (memcmp(e->target, p, e->tlen) != 0)
					continue;
			} else {
				if (e->tlen != (u32)len)
					continue;
				if (memcmp(e->target, p, len) != 0)
					continue;
			}
			if (is_exact) {
				exact = i;
				break;
			}
			if (wild < 0)
				wild = i;
		}

		/* a per-user key always wins over an all-users appid key,
		 * whatever order they were added in
		 */
		i = exact >= 0 ? exact : wild;
		if (i >= 0) {
			const struct kg_prop_entry *e = &t->e[i];

			if (kg_prop_is_dir(e)) {
				size_t rlen = strnlen(e->redirect, KG_PROP_LEN);
				size_t tail = len - e->tlen;

				if (rlen > 0 && rlen + tail < KG_PROP_LEN) {
					memcpy(buf, e->redirect, rlen);
					memcpy(buf + rlen, p + e->tlen, tail);
					buf[rlen + tail] = '\0';
					found = true;
				}
			} else {
				memcpy(buf, e->redirect, KG_PROP_LEN);
				found = true;
			}
		}
	}
	rcu_read_unlock();

	if (!found)
		return NULL;

	buf[KG_PROP_LEN - 1] = '\0';
	out = getname_kernel(buf);
	if (IS_ERR(out))
		return NULL;

	pr_info_ratelimited("uid %u comm %s redirect %s -> %s\n",
			    uid, current->comm, p, buf);

	return out;
}

static struct kg_prop_table *kg_prop_clone(struct kg_prop_table *old)
{
	struct kg_prop_table *t;

	t = kvmalloc(sizeof(*t), GFP_KERNEL);
	if (!t)
		return NULL;

	if (old) {
		t->count = old->count;
		memcpy(t->e, old->e, old->count * sizeof(t->e[0]));
	} else {
		t->count = 0;
	}

	return t;
}

static void kg_prop_publish(struct kg_prop_table *t)
{
	struct kg_prop_table *old;

	old = rcu_dereference_protected(kg_prop_map,
					lockdep_is_held(&kg_prop_lock));
	rcu_assign_pointer(kg_prop_map, t);

	if (t && t->count > 0)
		static_branch_enable(&kg_prop_key);
	else
		static_branch_disable(&kg_prop_key);

	if (old)
		kvfree_rcu(old, rcu);
}

static bool kg_prop_path_ok(const char *p)
{
	size_t len;

	if (!p || p[0] != '/')
		return false;

	len = strnlen(p, KG_PROP_LEN);
	if (len == 0 || len >= KG_PROP_LEN)
		return false;

	if (strstr(p, "/../"))
		return false;

	return true;
}

static bool kg_prop_key_ok(u32 key)
{
	u32 appid = key % KG_USER_OFF;

	if (appid < KG_APP_MIN || appid > KG_APP_MAX)
		return false;
	if (key / KG_USER_OFF > KG_USER_MAX)
		return false;

	return true;
}

static int kg_prop_add(u32 key, const char *target, const char *redirect)
{
	struct kg_prop_table *old, *t;
	size_t tlen;
	int i;

	if (!kg_prop_key_ok(key))
		return -ERANGE;
	if (!kg_prop_path_ok(target) || !kg_prop_path_ok(redirect))
		return -EINVAL;

	tlen = strnlen(target, KG_PROP_LEN);

	/* a directory target and its replacement have to agree on the trailing
	 * slash, so the tail of a matched path can simply be appended
	 */
	if ((target[tlen - 1] == '/') !=
	    (redirect[strnlen(redirect, KG_PROP_LEN) - 1] == '/'))
		return -EINVAL;

	mutex_lock(&kg_prop_lock);
	if (kg_prop_sealed) {
		mutex_unlock(&kg_prop_lock);
		return -EPERM;
	}

	old = rcu_dereference_protected(kg_prop_map,
					lockdep_is_held(&kg_prop_lock));
	t = kg_prop_clone(old);
	if (!t) {
		mutex_unlock(&kg_prop_lock);
		return -ENOMEM;
	}

	for (i = 0; i < t->count; i++) {
		if (t->e[i].key != key)
			continue;
		if (strncmp(t->e[i].target, target, KG_PROP_LEN) != 0)
			continue;
		strscpy(t->e[i].redirect, redirect, KG_PROP_LEN);
		kg_prop_publish(t);
		mutex_unlock(&kg_prop_lock);
		return 0;
	}

	if (t->count >= KG_PROP_MAX) {
		kvfree(t);
		mutex_unlock(&kg_prop_lock);
		pr_warn_ratelimited("table full at %d, uid %u keeps the real area\n",
				    KG_PROP_MAX, key);
		return -ENOSPC;
	}

	t->e[t->count].key = key;
	t->e[t->count].tlen = (u32)tlen;
	strscpy(t->e[t->count].target, target, KG_PROP_LEN);
	strscpy(t->e[t->count].redirect, redirect, KG_PROP_LEN);
	t->count++;
	kg_prop_publish(t);
	mutex_unlock(&kg_prop_lock);

	return 0;
}

static int kg_prop_del(u32 key)
{
	struct kg_prop_table *old, *t;
	int i, j;

	mutex_lock(&kg_prop_lock);
	if (kg_prop_sealed) {
		mutex_unlock(&kg_prop_lock);
		return -EPERM;
	}

	old = rcu_dereference_protected(kg_prop_map,
					lockdep_is_held(&kg_prop_lock));
	if (!old || old->count == 0) {
		mutex_unlock(&kg_prop_lock);
		return -ENOENT;
	}

	t = kg_prop_clone(old);
	if (!t) {
		mutex_unlock(&kg_prop_lock);
		return -ENOMEM;
	}

	for (i = 0, j = 0; i < old->count; i++) {
		if (old->e[i].key == key)
			continue;
		t->e[j] = old->e[i];
		j++;
	}

	if (j == old->count) {
		kvfree(t);
		mutex_unlock(&kg_prop_lock);
		return -ENOENT;
	}

	t->count = j;
	kg_prop_publish(t);
	mutex_unlock(&kg_prop_lock);

	return 0;
}

/*
 * Every rule of one uid is replaced by a single one in a single publish.
 *
 * The helper lays a rule per context file before the copy is whole, and the
 * fold then adds the rule for the whole directory. Dropping the per-file
 * rules with del first leaves a gap: between the two publishes the uid has
 * no rule at all, and whatever opens the area in that gap reads the real
 * values until it is restarted. Doing both in one publish leaves no gap,
 * and the slots the per-file rules held come back.
 */
static int kg_prop_only(u32 key, const char *target, const char *redirect)
{
	struct kg_prop_table *old, *t;
	size_t tlen;
	int i, j;

	if (!kg_prop_key_ok(key))
		return -ERANGE;
	if (!kg_prop_path_ok(target) || !kg_prop_path_ok(redirect))
		return -EINVAL;

	tlen = strnlen(target, KG_PROP_LEN);
	if (tlen == 0)
		return -EINVAL;
	if ((target[tlen - 1] == '/') !=
	    (redirect[strnlen(redirect, KG_PROP_LEN) - 1] == '/'))
		return -EINVAL;

	mutex_lock(&kg_prop_lock);
	if (kg_prop_sealed) {
		mutex_unlock(&kg_prop_lock);
		return -EPERM;
	}

	old = rcu_dereference_protected(kg_prop_map,
					lockdep_is_held(&kg_prop_lock));
	t = kg_prop_clone(old);
	if (!t) {
		mutex_unlock(&kg_prop_lock);
		return -ENOMEM;
	}

	for (i = 0, j = 0; old && i < old->count; i++) {
		if (old->e[i].key == key)
			continue;
		t->e[j] = old->e[i];
		j++;
	}

	if (j >= KG_PROP_MAX) {
		kvfree(t);
		mutex_unlock(&kg_prop_lock);
		pr_warn_ratelimited("table full at %d, uid %u keeps the real area\n",
				    KG_PROP_MAX, key);
		return -ENOSPC;
	}

	t->e[j].key = key;
	t->e[j].tlen = (u32)tlen;
	strscpy(t->e[j].target, target, KG_PROP_LEN);
	strscpy(t->e[j].redirect, redirect, KG_PROP_LEN);
	t->count = j + 1;
	kg_prop_publish(t);
	mutex_unlock(&kg_prop_lock);

	return 0;
}

static int kg_prop_clear(void)
{
	struct kg_prop_table *t;

	mutex_lock(&kg_prop_lock);
	if (kg_prop_sealed) {
		mutex_unlock(&kg_prop_lock);
		return -EPERM;
	}

	t = kg_prop_clone(NULL);
	if (!t) {
		mutex_unlock(&kg_prop_lock);
		return -ENOMEM;
	}

	kg_prop_publish(t);
	mutex_unlock(&kg_prop_lock);

	return 0;
}

static int kg_prop_seal(void)
{
	mutex_lock(&kg_prop_lock);
	kg_prop_sealed = true;
	mutex_unlock(&kg_prop_lock);

	return 0;
}

/*
 * The listing grows with the table, so it goes out through seq_file: the
 * fixed buffer it used before cut the list in the middle, and the state of
 * the table could not be read at all once it held more than a few dozen
 * rules. The three header lines keep their order and their place, because
 * the layer reads the rules from the fourth line on.
 */
static int kg_prop_show(struct seq_file *m, void *v)
{
	struct kg_prop_table *t;
	int i;

	mutex_lock(&kg_prop_lock);
	t = rcu_dereference_protected(kg_prop_map,
				      lockdep_is_held(&kg_prop_lock));
	seq_printf(m, "abi %d\n", KG_PROP_ABI);
	seq_printf(m, "sealed %d\n", kg_prop_sealed ? 1 : 0);
	seq_printf(m, "count %d\n", t ? t->count : 0);
	if (t) {
		for (i = 0; i < t->count; i++)
			seq_printf(m, "%u %s %s\n", t->e[i].key,
				   t->e[i].target, t->e[i].redirect);
	}
	mutex_unlock(&kg_prop_lock);

	return 0;
}

static int kg_prop_proc_open(struct inode *inode, struct file *file)
{
	return single_open(file, kg_prop_show, NULL);
}

static ssize_t kg_prop_proc_write(struct file *file, const char __user *ubuf,
				  size_t len, loff_t *off)
{
	char cmd[KG_CMD_MAX];
	char verb[16];
	char target[KG_PROP_LEN];
	char redirect[KG_PROP_LEN];
	unsigned int key = 0;
	int got, ret;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (len == 0 || len >= sizeof(cmd))
		return -EINVAL;
	if (copy_from_user(cmd, ubuf, len))
		return -EFAULT;
	cmd[len] = '\0';

	BUILD_BUG_ON(KG_PROP_W + 1 != KG_PROP_LEN);

	got = sscanf(cmd, "%15s %u %" KG__XSTR(KG_PROP_W) "s %" KG__XSTR(KG_PROP_W) "s",
		     verb, &key, target, redirect);
	if (got < 1)
		return -EINVAL;

	if (strcmp(verb, "add") == 0 && got >= 4)
		ret = kg_prop_add(key, target, redirect);
	else if (strcmp(verb, "only") == 0 && got >= 4)
		ret = kg_prop_only(key, target, redirect);
	else if (strcmp(verb, "del") == 0 && got >= 2)
		ret = kg_prop_del(key);
	else if (strcmp(verb, "clear") == 0)
		ret = kg_prop_clear();
	else if (strcmp(verb, "seal") == 0)
		ret = kg_prop_seal();
	else
		ret = -EINVAL;

	return ret ? ret : (ssize_t)len;
}

struct kg_prop_spot {
	unsigned long addr;
	unsigned long len;
	unsigned long ino;
	dev_t dev;
	char redirect[KG_PROP_LEN];
};

/*
 * A redirect only covers what is opened after the uid is in place. An app
 * never opens the property area at all: it inherits zygote's mapping, made
 * while the uid was still 0, so native reads inside the process keep seeing
 * the real values. Once the process becomes an app we therefore map the
 * replacement over the inherited mapping, at the same address and length,
 * so the pointers bionic already holds into the area stay valid.
 */
static bool kg_prop_wanted(u32 uid, u32 appid)
{
	struct kg_prop_table *t;
	bool hit = false;
	int i;

	rcu_read_lock();
	t = rcu_dereference(kg_prop_map);
	if (t) {
		for (i = 0; i < t->count; i++) {
			if (t->e[i].key != uid && t->e[i].key != appid)
				continue;
			if (strncmp(t->e[i].target, KG_PROP_AREA,
				    sizeof(KG_PROP_AREA) - 1) != 0)
				continue;
			hit = true;
			break;
		}
	}
	rcu_read_unlock();

	return hit;
}

static bool kg_prop_lookup(u32 uid, u32 appid, const char *path,
			   char *out, size_t outlen)
{
	struct kg_prop_table *t;
	size_t len = strnlen(path, KG_PROP_LEN);
	int exact = -1, wild = -1, i;
	bool found = false;

	if (len == 0 || len >= KG_PROP_LEN)
		return false;

	rcu_read_lock();
	t = rcu_dereference(kg_prop_map);
	if (t) {
		for (i = 0; i < t->count; i++) {
			const struct kg_prop_entry *e = &t->e[i];
			bool is_exact, is_wild;

			is_exact = e->key == uid;
			is_wild = e->key == appid;
			if (!is_exact && !is_wild)
				continue;
			if (kg_prop_is_dir(e)) {
				if (len <= e->tlen)
					continue;
				if (memcmp(e->target, path, e->tlen) != 0)
					continue;
			} else {
				if (e->tlen != (u32)len)
					continue;
				if (memcmp(e->target, path, len) != 0)
					continue;
			}
			if (is_exact) {
				exact = i;
				break;
			}
			if (wild < 0)
				wild = i;
		}
		i = exact >= 0 ? exact : wild;
		if (i >= 0) {
			const struct kg_prop_entry *e = &t->e[i];

			if (kg_prop_is_dir(e)) {
				size_t rlen = strnlen(e->redirect, KG_PROP_LEN);
				size_t tail = len - e->tlen;

				/* same shape as kg_prop_redirect: the rule
				 * names a directory, so the tail of the path
				 * is carried over to the replacement
				 */
				if (rlen > 0 && rlen + tail < outlen) {
					memcpy(out, e->redirect, rlen);
					memcpy(out + rlen, path + e->tlen, tail);
					out[rlen + tail] = '\0';
					found = true;
				}
			} else {
				strscpy(out, e->redirect, outlen);
				found = true;
			}
		}
	}
	rcu_read_unlock();

	return found;
}

static void kg_prop_remap_now(void)
{
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;
	struct kg_prop_spot *spot;
	char *buf;
	u32 uid, appid;
	int n = 0, i;

	if (!mm)
		return;

	uid = from_kuid(&init_user_ns, current_uid());
	appid = uid % KG_USER_OFF;
	if (appid < KG_APP_MIN || appid > KG_APP_MAX)
		return;

	buf = kmalloc(KG_PATH_MAX, GFP_KERNEL);
	spot = kcalloc(KG_REMAP_MAX, sizeof(*spot), GFP_KERNEL);
	if (!buf || !spot)
		goto out;

	if (mmap_read_lock_killable(mm))
		goto out;
	{
		VMA_ITERATOR(vmi, mm, 0);

		for_each_vma(vmi, vma) {
			const char *p;

			if (n == KG_REMAP_MAX) {
				pr_warn_ratelimited("uid %u over %d spots, the rest keeps the real area\n",
						    uid, KG_REMAP_MAX);
				break;
			}
			if (!vma->vm_file)
				continue;
			p = d_path(&vma->vm_file->f_path, buf, KG_PATH_MAX);
			if (IS_ERR(p))
				continue;
			if (strncmp(p, KG_PROP_AREA,
				    sizeof(KG_PROP_AREA) - 1) != 0)
				continue;
			if (!kg_prop_lookup(uid, appid, p, spot[n].redirect,
					    KG_PROP_LEN))
				continue;
			spot[n].addr = vma->vm_start;
			spot[n].len = vma->vm_end - vma->vm_start;
			spot[n].ino = file_inode(vma->vm_file)->i_ino;
			spot[n].dev = file_inode(vma->vm_file)->i_sb->s_dev;
			n++;
		}
	}
	mmap_read_unlock(mm);

	/* vm_mmap takes mmap_lock itself, so the swap happens without it */
	for (i = 0; i < n; i++) {
		struct file *f;
		unsigned long got;
		loff_t size;

		f = filp_open(spot[i].redirect, O_RDONLY | O_CLOEXEC, 0);
		if (IS_ERR(f)) {
			pr_warn_ratelimited("uid %u remap %s not opened %ld\n",
					    uid, spot[i].redirect,
					    PTR_ERR(f));
			continue;
		}
		/*
		 * The per-uid copy is built with hard links, so most of its
		 * files are the very inode the process already maps. Remapping
		 * one onto itself changes no byte and only costs the process
		 * its shared mapping, so leave those alone.
		 */
		if (file_inode(f)->i_ino == spot[i].ino &&
		    file_inode(f)->i_sb->s_dev == spot[i].dev) {
			filp_close(f, NULL);
			continue;
		}
		size = i_size_read(file_inode(f));
		if (size < (loff_t)spot[i].len) {
			pr_warn_ratelimited("uid %u remap %s is %lld of %lu\n",
					    uid, spot[i].redirect,
					    size, spot[i].len);
			filp_close(f, NULL);
			continue;
		}
		got = vm_mmap(f, spot[i].addr, spot[i].len, PROT_READ,
			      MAP_SHARED | MAP_FIXED, 0);
		filp_close(f, NULL);
		if (IS_ERR_VALUE(got))
			pr_warn_ratelimited("uid %u remap %s failed %ld\n",
					    uid, spot[i].redirect, (long)got);
		else
			pr_info_ratelimited("uid %u remap %s at %lx\n",
					    uid, spot[i].redirect,
					    spot[i].addr);
	}

out:
	kfree(spot);
	kfree(buf);
}

static void kg_prop_remap_work(struct callback_head *cb)
{
	kfree(cb);
	kg_prop_remap_now();
}

/*
 * Called from commit_creds(). Mapping work must not happen there, so the
 * swap is deferred to the return to user space, where nothing is held.
 */
void kg_prop_cred_changed(void)
{
	struct callback_head *cb;
	u32 uid, appid;

	if (!current->mm || (current->flags & PF_KTHREAD))
		return;

	uid = from_kuid(&init_user_ns, current_uid());
	appid = uid % KG_USER_OFF;
	if (appid < KG_APP_MIN || appid > KG_APP_MAX)
		return;
	if (!kg_prop_wanted(uid, appid))
		return;

	cb = kmalloc(sizeof(*cb), GFP_ATOMIC);
	if (!cb)
		return;

	init_task_work(cb, kg_prop_remap_work);
	if (task_work_add(current, cb, TWA_RESUME))
		kfree(cb);
}

static const struct proc_ops kg_prop_proc_ops = {
	.proc_open	= kg_prop_proc_open,
	.proc_read	= seq_read,
	.proc_lseek	= seq_lseek,
	.proc_release	= single_release,
	.proc_write	= kg_prop_proc_write,
};

static int __init kg_prop_init(void)
{
	if (!proc_create("kg_prop", 0600, NULL, &kg_prop_proc_ops))
		pr_warn("proc entry not created\n");

	return 0;
}

late_initcall(kg_prop_init);
