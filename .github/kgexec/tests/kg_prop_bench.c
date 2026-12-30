#include "linux/stub.h"

struct user_namespace init_user_ns;
u32 kg_test_uid = 0;
struct task kg_current = { "bench" };
struct filename *kg_last_out = NULL;
struct kg_remap_log kg_remaps[16];
int kg_remap_n = 0;
int kg_open_fail = 0;
long kg_open_size = 128 * 1024;
unsigned long kg_open_ino = 0;
struct super_block_stub kg_sb = { 7 };
static struct mm_struct kg_mm;

#define static_cut static
#include "kg_prop_body.c"

static int fails = 0;

static void chk(const char *what, int ok) {
    printf("%-52s %s\n", what, ok ? "ок" : "СБОЙ");
    if (!ok) fails++;
}

static int add(unsigned key, const char *t, const char *r) {
    char cmd[600];
    snprintf(cmd, sizeof(cmd), "add %u %s %s", key, t, r);
    return kg_prop_proc_write(NULL, cmd, strlen(cmd), NULL);
}

static const char *redir(u32 uid, const char *path) {
    struct filename in;
    in.name = path;
    kg_test_uid = uid;
    kg_last_out = NULL;
    struct filename *out = kg_prop_redirect(&in);
    return out ? out->name : NULL;
}

/* -- подмена унаследованного отображения -- */
static struct file g_files[8];
static struct vm_area_struct g_vmas[8];

static void map(int i, const char *path, unsigned long addr, unsigned long len)
{
    g_files[i].f_path.name = path;
    g_files[i].size = 128 * 1024;
    g_files[i].i_ino = 1000 + i;
    g_files[i].i_sb = &kg_sb;
    g_vmas[i].vm_start = addr;
    g_vmas[i].vm_end = addr + len;
    g_vmas[i].vm_file = &g_files[i];
}

static void remap_case(u32 uid, int n)
{
    kg_mm.v = g_vmas;
    kg_mm.n = n;
    kg_current.mm = &kg_mm;
    kg_test_uid = uid;
    kg_remap_n = 0;
    kg_prop_cred_changed();
}

static void bench_remap(void)
{
    const unsigned long L = 128 * 1024;

    kg_prop_proc_write(NULL, "clear", 5, NULL);
    add(10324, "/dev/__properties__/u:object_r:build_prop:s0",
        "/dev/envspoof/p10324/u:object_r:build_prop:s0");
    add(10324, "/dev/__properties__/u:object_r:radio_prop:s0",
        "/dev/envspoof/p10324/u:object_r:radio_prop:s0");

    map(0, "/dev/__properties__/property_info", 0x1000, L);
    map(1, "/dev/__properties__/u:object_r:build_prop:s0", 0x40000, L);
    map(2, "/dev/__properties__/u:object_r:radio_prop:s0", 0x80000, L);
    map(3, "/dev/__properties__/u:object_r:other_prop:s0", 0xc0000, L);
    map(4, "/apex/com.android.runtime/lib64/bionic/libc.so", 0x200000, L);

    remap_case(10324, 5);
    chk("подменены только два отображения с правилом", kg_remap_n == 2);
    chk("первое взято из каталога этого uid",
        kg_remap_n > 0 && strcmp(kg_remaps[0].src,
            "/dev/envspoof/p10324/u:object_r:build_prop:s0") == 0);
    chk("адрес и длина сохранены",
        kg_remap_n > 0 && kg_remaps[0].addr == 0x40000 && kg_remaps[0].len == L);
    chk("второе отображение тоже подменено",
        kg_remap_n > 1 && strcmp(kg_remaps[1].src,
            "/dev/envspoof/p10324/u:object_r:radio_prop:s0") == 0);

    /* Одно правило на каталог закрывает всю область: иначе на приложение
       уходит запись на каждый файл, и таблица кончается на восьмом.
       Подмена уже унаследованного отображения обязана понимать такое
       правило так же, как перенаправление открытия */
    kg_prop_proc_write(NULL, "clear", 5, NULL);
    add(10324, "/dev/__properties__/", "/dev/envspoof/p10324/");
    remap_case(10324, 5);
    /* правило на каталог закрывает всю область, включая файлы, которых в
       пофайловом перечне не было: ими область и выдавала себя */
    chk("по каталогу подменена вся область", kg_remap_n == 4);
    chk("хвост пути перенесён в замену",
        kg_remap_n > 0 && strcmp(kg_remaps[0].src,
            "/dev/envspoof/p10324/property_info") == 0);
    chk("файл вне пофайлового перечня тоже подменён",
        kg_remap_n > 3 && strcmp(kg_remaps[3].src,
            "/dev/envspoof/p10324/u:object_r:other_prop:s0") == 0);
    chk("чужой каталог по правилу не трогается", kg_remap_n == 4);
    chk("отображение остаётся разделяемым",
        kg_remap_n > 0 && (kg_remaps[0].flags & MAP_SHARED)
        && !(kg_remaps[0].flags & MAP_PRIVATE));

    /* Копия области строится жёсткими ссылками, и подменным у почти всех
       файлов оказывается тот же inode, что уже отображён. Перенос такого
       файла на себя не меняет ни байта и только отбирает у процесса
       разделяемое отображение: счётчик обновлений становится приватным и
       ожидающий свойства больше не просыпается. */
    kg_open_ino = 1001;
    remap_case(10324, 5);
    chk("жёсткая ссылка сама на себя не переносится", kg_remap_n == 3);
    chk("перенос прочих остался на месте",
        kg_remap_n > 0 && strcmp(kg_remaps[0].src,
            "/dev/envspoof/p10324/property_info") == 0);

    g_files[0].i_ino = 1001;
    g_files[2].i_ino = 1001;
    g_files[3].i_ino = 1001;
    remap_case(10324, 5);
    chk("область целиком из ссылок не переносится вовсе", kg_remap_n == 0);
    g_files[0].i_ino = 1000;
    g_files[2].i_ino = 1002;
    g_files[3].i_ino = 1003;
    kg_open_ino = 0;
    remap_case(10324, 5);
    chk("адрес и длина при каталоге сохранены",
        kg_remap_n > 1 && kg_remaps[1].addr == 0x40000 && kg_remaps[1].len == L);

    remap_case(10999, 5);
    chk("по каталогу чужому uid не подменяется ничего", kg_remap_n == 0);

    /* Правило профиля 0 своим профилем и ограничено: его uid численно
       равен appid, и общая запись на все профили от него неотличима.
       Клон без своей записи не переносится вовсе — иначе он уходил в
       чужой каталог и висел на запуске. */
    kg_prop_proc_write(NULL, "clear", 5, NULL);
    add(10324, "/dev/__properties__/", "/dev/envspoof/p10324/");
    remap_case(1110324, 5);
    chk("клон без своего правила не переносится",
        kg_remap_n == 0);
    remap_case(10324, 5);
    chk("сам профиль 0 переносится по своему правилу",
        kg_remap_n == 4 && strcmp(kg_remaps[0].src,
            "/dev/envspoof/p10324/property_info") == 0);
    add(1110324, "/dev/__properties__/", "/dev/envspoof/p1110324/");
    remap_case(1110324, 5);
    chk("со своей записью клон идёт в свой каталог",
        kg_remap_n == 4 && strcmp(kg_remaps[0].src,
            "/dev/envspoof/p1110324/property_info") == 0);

    kg_prop_proc_write(NULL, "clear", 5, NULL);
    add(10324, "/dev/__properties__/u:object_r:build_prop:s0",
        "/dev/envspoof/p10324/u:object_r:build_prop:s0");
    add(10324, "/dev/__properties__/u:object_r:radio_prop:s0",
        "/dev/envspoof/p10324/u:object_r:radio_prop:s0");

    remap_case(10999, 5);
    chk("чужому uid не подменяется ничего", kg_remap_n == 0);

    remap_case(0, 5);
    chk("системному uid не подменяется ничего", kg_remap_n == 0);

    kg_open_fail = 1;
    remap_case(10324, 5);
    chk("недоступная копия пропускается", kg_remap_n == 0);
    kg_open_fail = 0;

    kg_open_size = 4096;
    remap_case(10324, 5);
    chk("копия короче отображения пропускается", kg_remap_n == 0);
    kg_open_size = 128 * 1024;

    kg_current.mm = NULL;
    kg_test_uid = 10324;
    kg_remap_n = 0;
    kg_prop_cred_changed();
    chk("процесс без mm не трогается", kg_remap_n == 0);
    kg_current.mm = &kg_mm;
}

/* Образ сворачивает правила в одно на каталог только там, где ядро умеет
   разбирать его обеими сторонами. Узнать это оно может единственным
   способом — по номеру abi, поэтому номер обязан вырасти вместе с
   умением */
static void bench_abi(void)
{
    static struct seq_file m;

    m.n = 0;
    kg_prop_show(&m, NULL);
    chk("чтение отдаёт abi 4", strncmp(m.buf, "abi 4\n", 6) == 0);
    chk("правило на каталог понимают обе стороны",
        KG_PROP_ABI >= 3);
    chk("замена всех правил uid понимают обе стороны",
        KG_PROP_ABI >= 4);
}

/* Список растёт вместе с таблицей: прежний буфер в 8 КБ обрывал его на
   середине, и состояние таблицы нельзя было прочитать целиком */
static void bench_listing(void)
{
    static struct seq_file m;
    char t[64], d[64];
    int i, lines = 0;
    const char *p;

    kg_prop_proc_write(NULL, "clear", 5, NULL);
    for (i = 0; i < 400; i++) {
        snprintf(t, sizeof(t), "/proc/list%d", i);
        snprintf(d, sizeof(d), "/dev/list%d", i);
        add(10097, t, d);
    }
    m.n = 0;
    kg_prop_show(&m, NULL);
    for (p = m.buf; *p; p++)
        if (*p == '\n') lines++;
    chk("список отдаётся целиком, без обрыва", lines == 403);
    kg_prop_proc_write(NULL, "clear", 5, NULL);
}

/* Помощник кладёт правило на каждый файл области, свёртка ставит одно на
   каталог. Снятие прежних отдельной командой оставляло бы просвет, в
   котором приложение читает настоящие значения */
static void bench_only(void)
{
    char t[64], d[64];
    int i;

    kg_prop_proc_write(NULL, "clear", 5, NULL);
    for (i = 0; i < 24; i++) {
        snprintf(t, sizeof(t), "/dev/__properties__/ctx%d", i);
        snprintf(d, sizeof(d), "/dev/envspoof/p10098/ctx%d", i);
        add(10098, t, d);
    }
    add(10099, "/dev/__properties__/ctx0", "/dev/envspoof/p10099/ctx0");
    chk("пофайловые правила стоят",
        redir(10098, "/dev/__properties__/ctx5") != NULL);

    snprintf(t, sizeof(t), "only 10098 /dev/__properties__/ /dev/envspoof/p10098/");
    chk("замена принята", kg_prop_proc_write(NULL, t, strlen(t), NULL) > 0);
    chk("пофайловые сняты",
        redir(10098, "/dev/__properties__/ctx5") != NULL);
    chk("правило на каталог работает",
        strcmp(redir(10098, "/dev/__properties__/ctx5"),
               "/dev/envspoof/p10098/ctx5") == 0);
    chk("чужой uid замена не тронула",
        redir(10099, "/dev/__properties__/ctx0") != NULL);

    {
        static struct seq_file m;
        int lines = 0;
        const char *p;

        m.n = 0;
        kg_prop_show(&m, NULL);
        for (p = m.buf; *p; p++)
            if (*p == '\n') lines++;
        chk("на uid осталась одна запись вместо двадцати четырёх",
            lines == 5);
    }
    kg_prop_proc_write(NULL, "clear", 5, NULL);
}

int main(void) {
    char cmd[64];

    bench_abi();
    bench_listing();
    bench_only();

    chk("add точного пути принят", add(10091, "/proc/version", "/dev/envspoof/10091/version") > 0);
    chk("точный путь перенаправлен",
        redir(10091, "/proc/version") != NULL
        && strcmp(redir(10091, "/proc/version"), "/dev/envspoof/10091/version") == 0);
    chk("чужой uid не трогается", redir(10092, "/proc/version") == NULL);
    chk("другой путь не трогается", redir(10091, "/proc/cpuinfo") == NULL);

    chk("add каталога принят",
        add(10091, "/dev/__properties__/", "/dev/envspoof/10091/props/") > 0);
    const char *r = redir(10091, "/dev/__properties__/u:object_r:default_prop:s0");
    chk("файл в каталоге перенаправлен",
        r != NULL && strcmp(r, "/dev/envspoof/10091/props/u:object_r:default_prop:s0") == 0);
    r = redir(10091, "/dev/__properties__/property_info");
    chk("второй файл того же каталога",
        r != NULL && strcmp(r, "/dev/envspoof/10091/props/property_info") == 0);
    chk("сам каталог без хвоста не ловится",
        redir(10091, "/dev/__properties__") == NULL);
    chk("похожий каталог не ловится",
        redir(10091, "/dev/__properties__x/f") == NULL);

    chk("каталог без '/' в замене отвергнут",
        add(10093, "/proc/x/", "/dev/y") == -EINVAL);
    chk("замена без '/' в цели отвергнута",
        add(10093, "/proc/x", "/dev/y/") == -EINVAL);

    /* Правило профиля 0 не смеет трогать тот же пакет в других
       профилях: его uid численно равен appid, и прежде ядро считало
       такую запись общей на все профили. Приложение без своей подмены
       уводилось в чужой каталог, открыть который его uid не может, и
       висло на запуске. */
    chk("запись профиля 0 заведена",
        add(10500, "/proc/cpuinfo", "/dev/envspoof/b/p10500/cpuinfo") > 0);
    chk("профиль 0 её видит",
        redir(10500, "/proc/cpuinfo") != NULL);
    chk("профиль 11 её не видит",
        redir(1110500, "/proc/cpuinfo") == NULL);
    chk("профиль 10 её не видит",
        redir(1010500, "/proc/cpuinfo") == NULL);

    chk("свою запись профиль 11 получает отдельно",
        add(1110500, "/proc/cpuinfo", "/dev/envspoof/b/p1110500/cpuinfo") > 0);
    r = redir(1110500, "/proc/cpuinfo");
    chk("профиль 11 идёт в свой каталог",
        r != NULL && strcmp(r, "/dev/envspoof/b/p1110500/cpuinfo") == 0);
    r = redir(10500, "/proc/cpuinfo");
    chk("профиль 0 остался в своём каталоге",
        r != NULL && strcmp(r, "/dev/envspoof/b/p10500/cpuinfo") == 0);

    chk("системный uid отвергнут", add(1000, "/proc/version", "/dev/x") == -ERANGE);
    chk("номер профиля сверх предела отвергнут",
        add(100010091, "/proc/version", "/dev/x") == -ERANGE);
    chk("относительный путь отвергнут", add(10094, "proc/version", "/dev/x") == -EINVAL);
    chk("выход вверх отвергнут", add(10094, "/proc/../etc/x", "/dev/x") == -EINVAL);

    char longp[300];
    memset(longp, 'a', sizeof(longp) - 1);
    longp[0] = '/';
    longp[sizeof(longp) - 1] = '\0';
    chk("слишком длинный путь отвергнут", add(10095, longp, "/dev/x") == -EINVAL);

    int added = 0;
    for (int i = 0; i < 300; i++) {
        char t[64], d[64];
        snprintf(t, sizeof(t), "/proc/fill%d", i);
        snprintf(d, sizeof(d), "/dev/fill%d", i);
        if (add(10096, t, d) > 0) added++;
    }
    chk("таблица не переполняется", added <= KG_PROP_MAX && added > 100);

    snprintf(cmd, sizeof(cmd), "clear");
    kg_prop_proc_write(NULL, cmd, strlen(cmd), NULL);
    chk("после clear ничего не ловится", redir(10091, "/proc/version") == NULL);

    bench_remap();

    if (fails == 0) printf("KGPROP-OK\n");
    return fails == 0 ? 0 : 1;
}
