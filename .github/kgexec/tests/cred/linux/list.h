#ifndef KGSTUB_LIST
#define KGSTUB_LIST

struct hlist_node { struct hlist_node *next, **pprev; };
struct hlist_head { struct hlist_node *first; };

#define HLIST_HEAD_INIT { .first = NULL }
#define INIT_HLIST_HEAD(h) ((h)->first = NULL)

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

#define hlist_entry(ptr, type, member) \
	((type *)((char *)(ptr) - offsetof(type, member)))

#define hlist_for_each_entry(pos, head, member) \
	for (struct hlist_node *_n = (head)->first; \
	     _n && ((pos) = hlist_entry(_n, __typeof__(*(pos)), member), 1); \
	     _n = _n->next)

#endif
