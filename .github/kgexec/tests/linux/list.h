#ifndef KG_STUB_LIST_H
#define KG_STUB_LIST_H
#include <stddef.h>

struct hlist_node { struct hlist_node *next, **pprev; };
struct hlist_head { struct hlist_node *first; };

static inline void hlist_del_init(struct hlist_node *n)
{
	if (n->pprev) {
		*(n->pprev) = n->next;
		if (n->next)
			n->next->pprev = n->pprev;
		n->next = NULL;
		n->pprev = NULL;
	}
}

static inline void hlist_add_head(struct hlist_node *n, struct hlist_head *h)
{
	n->next = h->first;
	n->pprev = &h->first;
	if (h->first)
		h->first->pprev = &n->next;
	h->first = n;
}

static inline void hlist_replace(struct hlist_node *old, struct hlist_node *n)
{
	n->next = old->next;
	n->pprev = old->pprev;
	*(n->pprev) = n;
	if (n->next)
		n->next->pprev = &n->next;
	old->pprev = NULL;
	old->next = NULL;
}

#define hlist_entry(ptr, type, member) \
	((type *)((char *)(ptr) - offsetof(type, member)))

#define hlist_for_each_entry(pos, head, member) \
	for (struct hlist_node *_n = (head)->first; \
	     _n && ((pos) = hlist_entry(_n, __typeof__(*(pos)), member), 1); \
	     _n = _n->next)

#define hlist_for_each_entry_safe(pos, tmp, head, member) \
	for (struct hlist_node *_n = (head)->first, *_t = NULL; \
	     _n && ((tmp) = (void *)(_t = _n->next), \
		    (pos) = hlist_entry(_n, __typeof__(*(pos)), member), 1); \
	     _n = _t)

#endif
