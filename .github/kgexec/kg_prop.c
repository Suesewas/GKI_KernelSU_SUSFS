// SPDX-License-Identifier: GPL-2.0-only

#define pr_fmt(fmt) "kg_prop: " fmt

#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/gfp.h>
#include <linux/hash.h>
#include <linux/init.h>
#include <linux/jump_label.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mman.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/printk.h>
#include <linux/proc_fs.h>
#include <linux/rculist.h>
#include <linux/seq_file.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/task_work.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>

#include <linux/kg_prop.h>

#define KG_PROP_ABI	6
#define KG_PROP_LEN	128
#define KG_PROP_W	127
#define KG_PROP_BITS	8
#define KG_PROP_SLOTS	(1 << KG_PROP_BITS)
#define KG__STR(x)	#x
#define KG__XSTR(x)	KG__STR(x)
#define KG_APP_MIN	10000
#define KG_APP_MAX	19999
#define KG_USER_OFF	100000
#define KG_USER_MAX	999
#define KG_PROP_AREA	"/dev/__properties__/"
#define KG_PATH_MAX	256
#define KG_CMD_MAX	512

/*
 * A target ending in '/' matches by prefix: every path below it is rewritten
 * under redirect, which then has to end in '/' as well. The property area is
 * not a single file, so one such rule covers it instead of one rule per
 * context file.
 */
struct kg_prop_rule {
	u32 tlen;
	char target[KG_PROP_LEN];
	char redirect[KG_PROP_LEN];
};

/*
 * key holds a full uid (userid * KG_USER_OFF + appid) and matches that one
 * app in that one android user, and nothing else.
 *
 * A key used to match by bare appid as well, so that one entry covered the
 * app in every user. The uid of an app in user 0 is itself a bare appid,
 * and the two could not be told apart: every rule of user 0 silently
 * reached the same package in users 10, 11 and the rest, where it pointed
 * at a directory that uid cannot open. The property area of such an app
 * could not be opened at all, its property subsystem went round in circles
 * and the system killed it on the start timeout - apps hung without any
 * spoofing of their own. Nothing ever wrote a bare appid on purpose: both
 * writers name a full uid.
 *
 * One record holds every rule of one uid, in the order they were written,
 * and is sized to exactly those rules. The rules used to sit in one array
 * for the whole system, and that array had a fixed length: on a device
 * where every app gets a rule the table ended mid-install, and the apps
 * behind the edge silently kept the real values. A record is never edited
 * in place - a change builds the whole record anew and swaps it into the
 * bucket in one store, so a reader sees the uid's rules either all before
 * or all after the change, and never none of them.
 */
struct kg_prop_app {
	struct hlist_node node;
	struct rcu_head rcu;
	u32 key;
	u32 n;
	struct kg_prop_rule r[];
};

DEFINE_STATIC_KEY_FALSE(kg_prop_key);

static struct hlist_head kg_prop_tab[KG_PROP_SLOTS];
static DEFINE_MUTEX(kg_prop_lock);
static bool kg_prop_sealed;
static u32 kg_prop_count;

/*
 * A refusal used to reach dmesg alone, where nothing above the kernel reads
 * it, and the app was left with the real values without a word. Every kind
 * is counted and the last refusal is kept whole, so /proc/kg_prop answers
 * what was refused, to which uid and over which path.
 */
static u32 kg_fail_table;
static u32 kg_fail_remap;
static u32 kg_fail_open;
static u32 kg_fail_short;
static u32 kg_remap_q;
static const char *kg_fail_kind;
static u32 kg_fail_uid;
static char kg_fail_path[KG_PROP_LEN];

static u32 kg_prop_slot(u32 key)
{
	return hash_32(key, KG_PROP_BITS);
}

/* callers must not hold kg_prop_lock */
static void kg_prop_fail(u32 *n, const char *kind, u32 uid, const char *path)
{
	mutex_lock(&kg_prop_lock);
	(*n)++;
	kg_fail_kind = kind;
	kg_fail_uid = uid;
	strscpy(kg_fail_path, path, sizeof(kg_fail_path));
	mutex_unlock(&kg_prop_lock);
}

static bool kg_prop_is_dir(const struct kg_prop_rule *e)
{
	return e->tlen > 0 && e->target[e->tlen - 1] == '/';
}

static bool kg_prop_lookup(u32 uid, const char *path, char *out, size_t outlen)
{
	struct kg_prop_app *a;
	size_t len = strnlen(path, KG_PROP_LEN);
	bool found = false;
	u32 i;

	if (len == 0 || len >= KG_PROP_LEN)
		return false;

	rcu_read_lock();
	hlist_for_each_entry_rcu(a, &kg_prop_tab[kg_prop_slot(uid)], node) {
		if (a->key != uid)
			continue;

		for (i = 0; i < a->n; i++) {
			const struct kg_prop_rule *e = &a->r[i];

			if (kg_prop_is_dir(e)) {
				size_t rlen, tail;

				if (len <= e->tlen)
					continue;
				if (memcmp(e->target, path, e->tlen) != 0)
					continue;
				/* the rule names a directory, so the tail of
				 * the path is carried over to the replacement
				 */
				rlen = strnlen(e->redirect, KG_PROP_LEN);
				tail = len - e->tlen;
				if (rlen == 0 || rlen + tail >= outlen)
					break;
				memcpy(out, e->redirect, rlen);
				memcpy(out + rlen, path + e->tlen, tail);
				out[rlen + tail] = '\0';
			} else {
				if (e->tlen != (u32)len)
					continue;
				if (memcmp(e->target, path, len) != 0)
					continue;
				strscpy(out, e->redirect, outlen);
			}
			found = true;
			break;
		}
		break;
	}
	rcu_read_unlock();

	return found;
}

struct filename *kg_prop_redirect(struct filename *name)
{
	struct filename *out;
	char buf[KG_PROP_LEN];
	const char *p;
	u32 uid, appid;

	if (!name || IS_ERR(name))
		return NULL;

	p = name->name;
	if (!p || p[0] != '/')
		return NULL;

	uid = from_kuid(&init_user_ns, current_uid());
	appid = uid % KG_USER_OFF;
	if (appid < KG_APP_MIN || appid > KG_APP_MAX)
		return NULL;

	if (!kg_prop_lookup(uid, p, buf, sizeof(buf)))
		return NULL;

	out = getname_kernel(buf);
	if (IS_ERR(out))
		return NULL;

	pr_info_ratelimited("uid %u comm %s redirect %s -> %s\n",
			    uid, current->comm, p, buf);

	return out;
}

static struct kg_prop_app *kg_prop_find(u32 key)
{
	struct kg_prop_app *a;

	hlist_for_each_entry(a, &kg_prop_tab[kg_prop_slot(key)], node) {
		if (a->key == key)
			return a;
	}

	return NULL;
}

static struct kg_prop_app *kg_prop_alloc(u32 key, u32 n)
{
	struct kg_prop_app *a;

	a = kvmalloc(sizeof(*a) + (size_t)n * sizeof(a->r[0]), GFP_KERNEL);
	if (!a)
		return NULL;

	a->key = key;
	a->n = n;

	return a;
}

static void kg_prop_set_rule(struct kg_prop_rule *e, const char *target,
			     const char *redirect)
{
	e->tlen = (u32)strnlen(target, KG_PROP_LEN);
	strscpy(e->target, target, KG_PROP_LEN);
	strscpy(e->redirect, redirect, KG_PROP_LEN);
}

static void kg_prop_arm(void)
{
	if (kg_prop_count > 0)
		static_branch_enable(&kg_prop_key);
	else
		static_branch_disable(&kg_prop_key);
}

static void kg_prop_hold(struct kg_prop_app *fresh, struct kg_prop_app *old)
{
	if (old) {
		hlist_replace_rcu(&old->node, &fresh->node);
		kg_prop_count -= old->n;
		kvfree_rcu(old, rcu);
	} else {
		hlist_add_head_rcu(&fresh->node,
				   &kg_prop_tab[kg_prop_slot(fresh->key)]);
	}

	kg_prop_count += fresh->n;
	kg_prop_arm();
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

/* a directory target and its replacement have to agree on the trailing
 * slash, so the tail of a matched path can simply be appended
 */
static bool kg_prop_pair_ok(const char *target, const char *redirect)
{
	size_t tlen = strnlen(target, KG_PROP_LEN);

	if (tlen == 0)
		return false;

	return (target[tlen - 1] == '/') ==
	       (redirect[strnlen(redirect, KG_PROP_LEN) - 1] == '/');
}

static int kg_prop_add(u32 key, const char *target, const char *redirect)
{
	struct kg_prop_app *old, *fresh;
	u32 i, n, at;

	if (!kg_prop_key_ok(key))
		return -ERANGE;
	if (!kg_prop_path_ok(target) || !kg_prop_path_ok(redirect))
		return -EINVAL;
	if (!kg_prop_pair_ok(target, redirect))
		return -EINVAL;

	mutex_lock(&kg_prop_lock);
	if (kg_prop_sealed) {
		mutex_unlock(&kg_prop_lock);
		return -EPERM;
	}

	/* the same target is rewritten in place, a new one goes to the end:
	 * the first rule that matches a path wins, and the order the writer
	 * laid the rules in therefore has to be kept
	 */
	old = kg_prop_find(key);
	n = old ? old->n : 0;
	at = n;
	for (i = 0; i < n; i++) {
		if (strncmp(old->r[i].target, target, KG_PROP_LEN) == 0) {
			at = i;
			break;
		}
	}

	fresh = kg_prop_alloc(key, at == n ? n + 1 : n);
	if (!fresh) {
		mutex_unlock(&kg_prop_lock);
		kg_prop_fail(&kg_fail_table, "table", key, target);
		return -ENOMEM;
	}

	for (i = 0; i < n; i++)
		fresh->r[i] = old->r[i];
	kg_prop_set_rule(&fresh->r[at], target, redirect);

	kg_prop_hold(fresh, old);
	mutex_unlock(&kg_prop_lock);

	return 0;
}

static int kg_prop_del(u32 key)
{
	struct kg_prop_app *old;

	mutex_lock(&kg_prop_lock);
	if (kg_prop_sealed) {
		mutex_unlock(&kg_prop_lock);
		return -EPERM;
	}

	old = kg_prop_find(key);
	if (!old) {
		mutex_unlock(&kg_prop_lock);
		return -ENOENT;
	}

	hlist_del_rcu(&old->node);
	kg_prop_count -= old->n;
	kvfree_rcu(old, rcu);
	kg_prop_arm();
	mutex_unlock(&kg_prop_lock);

	return 0;
}

/*
 * Every rule of one uid is replaced by a single one in a single store.
 *
 * The helper lays a rule per context file before the copy is whole, and the
 * fold then adds the rule for the whole directory. Dropping the per-file
 * rules with del first leaves a gap: between the two writes the uid has no
 * rule at all, and whatever opens the area in that gap reads the real
 * values until it is restarted.
 */
static int kg_prop_only(u32 key, const char *target, const char *redirect)
{
	struct kg_prop_app *old, *fresh;

	if (!kg_prop_key_ok(key))
		return -ERANGE;
	if (!kg_prop_path_ok(target) || !kg_prop_path_ok(redirect))
		return -EINVAL;
	if (!kg_prop_pair_ok(target, redirect))
		return -EINVAL;

	mutex_lock(&kg_prop_lock);
	if (kg_prop_sealed) {
		mutex_unlock(&kg_prop_lock);
		return -EPERM;
	}

	fresh = kg_prop_alloc(key, 1);
	if (!fresh) {
		mutex_unlock(&kg_prop_lock);
		kg_prop_fail(&kg_fail_table, "table", key, target);
		return -ENOMEM;
	}

	kg_prop_set_rule(&fresh->r[0], target, redirect);
	old = kg_prop_find(key);
	kg_prop_hold(fresh, old);
	mutex_unlock(&kg_prop_lock);

	return 0;
}

static int kg_prop_clear(void)
{
	struct kg_prop_app *a;
	struct hlist_node *tmp;
	int i;

	mutex_lock(&kg_prop_lock);
	if (kg_prop_sealed) {
		mutex_unlock(&kg_prop_lock);
		return -EPERM;
	}

	for (i = 0; i < KG_PROP_SLOTS; i++) {
		hlist_for_each_entry_safe(a, tmp, &kg_prop_tab[i], node) {
			hlist_del_rcu(&a->node);
			kvfree_rcu(a, rcu);
		}
	}

	kg_prop_count = 0;
	kg_prop_arm();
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
 * rules.
 *
 * The header holds the counters of refused work as well, and its length is
 * therefore no longer fixed: the rules begin after the line 'rules', not at
 * a line counted from the top.
 */
static int kg_prop_show(struct seq_file *m, void *v)
{
	struct kg_prop_app *a;
	u32 i;
	int slot;

	mutex_lock(&kg_prop_lock);
	seq_printf(m, "abi %d\n", KG_PROP_ABI);
	seq_printf(m, "sealed %d\n", kg_prop_sealed ? 1 : 0);
	seq_printf(m, "count %u\n", kg_prop_count);
	seq_printf(m, "fail_table %u\n", kg_fail_table);
	seq_printf(m, "fail_remap %u\n", kg_fail_remap);
	seq_printf(m, "fail_open %u\n", kg_fail_open);
	seq_printf(m, "fail_short %u\n", kg_fail_short);
	seq_printf(m, "remap_q %u\n", kg_remap_q);
	if (kg_fail_kind)
		seq_printf(m, "last_fail %s %u %s\n", kg_fail_kind,
			   kg_fail_uid, kg_fail_path);
	else
		seq_puts(m, "last_fail none\n");
	seq_puts(m, "rules\n");
	for (slot = 0; slot < KG_PROP_SLOTS; slot++) {
		hlist_for_each_entry(a, &kg_prop_tab[slot], node) {
			for (i = 0; i < a->n; i++)
				seq_printf(m, "%u %s %s\n", a->key,
					   a->r[i].target, a->r[i].redirect);
		}
	}
	mutex_unlock(&kg_prop_lock);

	return 0;
}

static int kg_prop_remap_uid(u32 uid);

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
	else if (strcmp(verb, "remap") == 0 && got >= 2)
		ret = kg_prop_remap_uid(key);
	else if (strcmp(verb, "clear") == 0)
		ret = kg_prop_clear();
	else if (strcmp(verb, "seal") == 0)
		ret = kg_prop_seal();
	else
		ret = -EINVAL;

	return ret ? ret : (ssize_t)len;
}

/*
 * One chunk of the inherited mapping. The chunks are gathered into a chain
 * as the areas are walked: how many the process holds is known only by
 * walking them, and taking the first few left the rest of the area real.
 */
struct kg_prop_spot {
	struct kg_prop_spot *next;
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
static bool kg_prop_wanted(u32 uid)
{
	struct kg_prop_app *a;
	bool hit = false;
	u32 i;

	rcu_read_lock();
	hlist_for_each_entry_rcu(a, &kg_prop_tab[kg_prop_slot(uid)], node) {
		if (a->key != uid)
			continue;

		for (i = 0; i < a->n; i++) {
			if (strncmp(a->r[i].target, KG_PROP_AREA,
				    sizeof(KG_PROP_AREA) - 1) != 0)
				continue;
			hit = true;
			break;
		}
		break;
	}
	rcu_read_unlock();

	return hit;
}

/*
 * Search key for a mapping. The real area gives the path as it stands; a
 * copy from an earlier slot gives the name of its own context. Without the
 * second case a process already moved onto a copy stayed on it: the area is
 * rebuilt into a free slot whenever the set changes, and the old slot could
 * neither be reused nor removed while one such process lived, so the layer
 * had to drop it from under the process and the spoof fell away.
 *
 * The spoof root is not spelled out here: the layer chooses it. A context
 * name is enough to tell a copy apart.
 */
static const char *kg_prop_map_key(const char *p, char *key, size_t len)
{
	const char *base;

	if (strncmp(p, KG_PROP_AREA, sizeof(KG_PROP_AREA) - 1) == 0)
		return p;
	base = strrchr(p, '/');
	if (!base)
		return NULL;
	base++;
	if (strncmp(base, "u:object_r:", 11) != 0)
		return NULL;
	if (snprintf(key, len, "%s%s", KG_PROP_AREA, base) >= (int)len)
		return NULL;
	return key;
}

static void kg_prop_remap_now(void)
{
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;
	struct kg_prop_spot *head = NULL, *tail = NULL, *s;
	char red[KG_PROP_LEN];
	bool nomem = false;
	char *buf, *key;
	u32 uid, appid;

	if (!mm)
		return;

	uid = from_kuid(&init_user_ns, current_uid());
	appid = uid % KG_USER_OFF;
	if (appid < KG_APP_MIN || appid > KG_APP_MAX)
		return;

	buf = kmalloc(KG_PATH_MAX * 2, GFP_KERNEL);
	if (!buf) {
		kg_prop_fail(&kg_fail_remap, "remap", uid, "-");
		return;
	}
	key = buf + KG_PATH_MAX;

	if (mmap_read_lock_killable(mm)) {
		kfree(buf);
		kg_prop_fail(&kg_fail_remap, "remap", uid, "-");
		return;
	}
	{
		VMA_ITERATOR(vmi, mm, 0);

		for_each_vma(vmi, vma) {
			const char *p, *k;

			if (!vma->vm_file)
				continue;
			p = d_path(&vma->vm_file->f_path, buf, KG_PATH_MAX);
			if (IS_ERR(p))
				continue;
			k = kg_prop_map_key(p, key, KG_PATH_MAX);
			if (!k)
				continue;
			if (!kg_prop_lookup(uid, k, red, sizeof(red)))
				continue;
			if (strcmp(red, p) == 0)
				continue;
			s = kmalloc(sizeof(*s), GFP_KERNEL);
			if (!s) {
				nomem = true;
				break;
			}
			s->next = NULL;
			s->addr = vma->vm_start;
			s->len = vma->vm_end - vma->vm_start;
			s->ino = file_inode(vma->vm_file)->i_ino;
			s->dev = file_inode(vma->vm_file)->i_sb->s_dev;
			strscpy(s->redirect, red, KG_PROP_LEN);
			if (tail)
				tail->next = s;
			else
				head = s;
			tail = s;
		}
	}
	mmap_read_unlock(mm);
	kfree(buf);

	if (nomem)
		kg_prop_fail(&kg_fail_remap, "remap", uid, "-");

	/* vm_mmap takes mmap_lock itself, so the swap happens without it */
	while (head) {
		struct file *f;
		unsigned long got;
		loff_t size;

		s = head;
		head = s->next;

		f = filp_open(s->redirect, O_RDONLY | O_CLOEXEC, 0);
		if (IS_ERR(f)) {
			kg_prop_fail(&kg_fail_open, "open", uid, s->redirect);
			pr_warn_ratelimited("uid %u remap %s not opened %ld\n",
					    uid, s->redirect, PTR_ERR(f));
			kfree(s);
			continue;
		}
		/*
		 * The per-uid copy is built with hard links, so most of its
		 * files are the very inode the process already maps. Remapping
		 * one onto itself changes no byte and only costs the process
		 * its shared mapping, so leave those alone.
		 */
		if (file_inode(f)->i_ino == s->ino &&
		    file_inode(f)->i_sb->s_dev == s->dev) {
			filp_close(f, NULL);
			kfree(s);
			continue;
		}
		size = i_size_read(file_inode(f));
		if (size < (loff_t)s->len) {
			kg_prop_fail(&kg_fail_short, "short", uid, s->redirect);
			pr_warn_ratelimited("uid %u remap %s is %lld of %lu\n",
					    uid, s->redirect, size, s->len);
			filp_close(f, NULL);
			kfree(s);
			continue;
		}
		got = vm_mmap(f, s->addr, s->len, PROT_READ,
			      MAP_SHARED | MAP_FIXED, 0);
		filp_close(f, NULL);
		if (IS_ERR_VALUE(got)) {
			kg_prop_fail(&kg_fail_remap, "remap", uid, s->redirect);
			pr_warn_ratelimited("uid %u remap %s failed %ld\n",
					    uid, s->redirect, (long)got);
		} else {
			pr_info_ratelimited("uid %u remap %s at %lx\n",
					    uid, s->redirect, s->addr);
		}
		kfree(s);
	}
}

static void kg_prop_remap_work(struct callback_head *cb)
{
	kfree(cb);
	kg_prop_remap_now();
}

/*
 * A rule can arrive after the process is already up: the switch is turned
 * on by hand, an app is added, the area is rebuilt when the operator
 * properties change. Such a process keeps the mappings it inherited from
 * zygote and reads the real device until it is restarted. Killing it is a
 * poor cure, so the layer asks for the remap instead: the work queued here
 * is the one the uid change already uses, and the task performs it itself.
 * Asking twice costs nothing — a mapping already swapped no longer lives
 * under the real area and is passed over.
 *
 * TWA_SIGNAL, not TWA_RESUME: an app's main thread waits in epoll for
 * minutes at a time, and work left for its return to userspace would sit
 * there just as long.
 */
static int kg_prop_remap_uid(u32 want)
{
	struct task_struct *p;
	u32 appid = want % KG_USER_OFF;
	unsigned int q = 0;

	if (appid < KG_APP_MIN || appid > KG_APP_MAX)
		return -EINVAL;

	rcu_read_lock();
	for_each_process(p) {
		struct callback_head *cb;

		if (p->flags & PF_KTHREAD)
			continue;
		if (from_kuid(&init_user_ns, task_uid(p)) != want)
			continue;
		cb = kmalloc(sizeof(*cb), GFP_ATOMIC);
		if (!cb)
			break;
		init_task_work(cb, kg_prop_remap_work);
		if (task_work_add(p, cb, TWA_SIGNAL))
			kfree(cb);
		else
			q++;
	}
	rcu_read_unlock();

	kg_remap_q += q;
	pr_info("remap uid %u queued %u\n", want, q);
	return 0;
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
	if (!kg_prop_wanted(uid))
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
