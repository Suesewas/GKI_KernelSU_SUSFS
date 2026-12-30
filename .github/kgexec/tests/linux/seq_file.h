#ifndef KG_SEQ_FILE_H
#define KG_SEQ_FILE_H
#include <stdarg.h>
#include <stdio.h>

struct seq_file {
	char buf[65536];
	int n;
};

static inline void seq_printf(struct seq_file *m, const char *fmt, ...)
{
	va_list ap;
	int left = (int)sizeof(m->buf) - m->n;

	if (left <= 1)
		return;
	va_start(ap, fmt);
	m->n += vsnprintf(m->buf + m->n, (size_t)left, fmt, ap);
	va_end(ap);
	if (m->n > (int)sizeof(m->buf) - 1)
		m->n = (int)sizeof(m->buf) - 1;
}

static inline void seq_puts(struct seq_file *m, const char *s)
{
	seq_printf(m, "%s", s);
}

#define single_open(f, show, d) 0
#define single_release ((void *)0)
#define seq_read ((void *)0)
#define seq_lseek ((void *)0)
#endif
