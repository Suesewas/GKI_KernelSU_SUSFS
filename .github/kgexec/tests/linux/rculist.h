#ifndef KG_STUB_RCULIST_H
#define KG_STUB_RCULIST_H
#include "list.h"

#define hlist_for_each_entry_rcu(pos, head, member) \
	hlist_for_each_entry(pos, head, member)
#define hlist_add_head_rcu(n, h) hlist_add_head(n, h)
#define hlist_del_rcu(n) hlist_del_init(n)
#define hlist_replace_rcu(o, n) hlist_replace(o, n)
#endif
