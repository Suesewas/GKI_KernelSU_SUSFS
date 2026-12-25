#include "linux/stub.h"

#ifndef KGSTUB_SPIN
#define KGSTUB_SPIN
typedef struct { int x; } spinlock_t;
#define DEFINE_SPINLOCK(n) spinlock_t n
#define spin_lock_init(l) do { (void)(l); } while (0)
#define spin_lock(l) do { (void)(l); } while (0)
#define spin_unlock(l) do { (void)(l); } while (0)
#define spin_lock_irqsave(l, f) do { (void)(l); (f) = 0; } while (0)
#define spin_unlock_irqrestore(l, f) do { (void)(l); (void)(f); } while (0)
#define hlist_for_each_entry_safe(pos, tmp, head, member) \
	for (struct hlist_node *_n = (head)->first, *_t = NULL; \
	     _n && ((tmp) = (void *)(_t = _n->next), \
		    (pos) = hlist_entry(_n, __typeof__(*(pos)), member), 1); \
	     _n = _t)
#define find_task_by_pid_ns(p, ns) ((struct task_struct *)0)
struct pid_namespace { int x; };
extern struct pid_namespace init_pid_ns;
#endif
