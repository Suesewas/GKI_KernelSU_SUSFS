#ifndef KGSTUB_CAPABILITY
#define KGSTUB_CAPABILITY

typedef struct { unsigned long long val; } kernel_cap_t;

static inline int cap_issubset(kernel_cap_t a, kernel_cap_t b)
{
	return (a.val & ~b.val) == 0;
}

#endif
