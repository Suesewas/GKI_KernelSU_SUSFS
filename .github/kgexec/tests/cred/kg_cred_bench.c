/* Стенд слоя учётных данных.
 *
 * Проверяется главное: запись доверия может быть полным uid — тогда она
 * касается приложения в одном пользователе Android, — либо голым appid,
 * и тогда действует во всех. Прежде ключ был только appid, и доверие,
 * выданное в профиле 0, судило то же приложение в профиле 10.
 */
#include "linux/stub.h"

struct user_namespace init_user_ns;
u32 kg_test_uid;
struct task_struct kg_task = { .comm = "bench", .pid = 1 };


/* Пути стенду не нужны: проверяется ключ доверия. */
char *kg_d_path_path(struct path *p, char *buf, int n)
{
	(void)p;
	strncpy(buf, "/", (size_t)n - 1);
	buf[n - 1] = '\0';

	return buf;
}

void __putname(char *n) { (void)n; }

#include "kg_cred_body.c"

static int checks;
static int fails;

static void chk(const char *what, int ok)
{
	checks++;
	printf("%-56s %s\n", what, ok ? "ок" : "СБОЙ");
	if (!ok)
		fails++;
}

static int cmd(const char *s)
{
	ssize_t r = kg_cred_write(NULL, s, strlen(s), NULL);

	return r < 0 ? (int)r : 0;
}

int main(void)
{
	/* -- голый appid: доверие во всех пользователях -- */
	chk("общий appid принимается", cmd("trust 10281") == 0);
	chk("в профиле 0 доверие есть", kg_trusted_uid(10281));
	chk("в профиле 10 общий appid тоже действует",
	    kg_trusted_uid(1010281));
	chk("другому приложению доверия нет", !kg_trusted_uid(10282));

	chk("список очищается", cmd("trust clear") == 0);
	chk("после очистки доверия нет", !kg_trusted_uid(10281));

	/* -- полный uid: доверие в одном пользователе -- */
	chk("ключ одного пользователя принимается", cmd("trust 1010281") == 0);
	chk("в своём профиле доверие есть", kg_trusted_uid(1010281));
	chk("в профиле 0 того же приложения доверия нет",
	    !kg_trusted_uid(10281));
	chk("в третьем профиле доверия нет", !kg_trusted_uid(1110281));

	/* -- оба ключа рядом -- */
	chk("общий appid добавляется рядом", cmd("trust 10281") == 0);
	chk("теперь доверие и в профиле 0", kg_trusted_uid(10281));
	chk("и в своём профиле", kg_trusted_uid(1010281));

	chk("список очищается второй раз", cmd("trust clear") == 0);

	/* -- границы ключа -- */
	chk("системный uid принимается", cmd("trust 1000") == 0);
	chk("appid ниже системного отвергается", cmd("trust 999") == -ERANGE);
	chk("номер пользователя выше предела отвергается",
	    cmd("trust 100010281") == -ERANGE);
	chk("последний допустимый профиль принимается",
	    cmd("trust 99910281") == 0);
	chk("в нём доверие и есть", kg_trusted_uid(99910281));

	chk("список очищается третий раз", cmd("trust clear") == 0);

	/* -- пачка через begin/commit -- */
	chk("пачка открывается", cmd("trust begin") == 0);
	chk("в пачку идёт полный uid", cmd("trust 1010281") == 0);
	chk("до commit доверия нет", !kg_trusted_uid(1010281));
	chk("пачка применяется", cmd("trust commit") == 0);
	chk("после commit доверие в своём профиле есть",
	    kg_trusted_uid(1010281));
	chk("после commit в профиле 0 доверия нет", !kg_trusted_uid(10281));

	printf("\nпроверок: %d, сбоев: %d\n", checks, fails);
	printf("%s\n", fails ? "KGCRED-FAIL" : "KGCRED-OK");

	return fails ? 1 : 0;
}
