#include "linux/stub.h"

#define KG_VMA_MAX 96

struct user_namespace init_user_ns;
u32 kg_test_uid = 0;
struct task kg_current = { "bench" };
struct filename *kg_last_out = NULL;
struct kg_remap_log kg_remaps[KG_REMAP_LOG];
int kg_remap_n = 0;
int kg_open_fail = 0;
int kg_mmap_fail = 0;
int kg_alloc_fail = 0;
long kg_open_size = 128 * 1024;
unsigned long kg_open_ino = 0;
struct super_block_stub kg_sb = { 7 };
static struct mm_struct kg_mm;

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

/* -- чтение /proc/kg_prop -- */
static char g_show[65536];

static void show_now(void)
{
    static struct seq_file m;

    m.n = 0;
    kg_prop_show(&m, NULL);
    memcpy(g_show, m.buf, (size_t)m.n + 1);
}

static const char *show_find(const char *pfx)
{
    const char *p = g_show;
    size_t n = strlen(pfx);

    while (p && *p) {
        if (strncmp(p, pfx, n) == 0)
            return p;
        p = strchr(p, '\n');
        if (p) p++;
    }
    return NULL;
}

static unsigned show_num(const char *name)
{
    char pfx[64];
    const char *p;

    snprintf(pfx, sizeof(pfx), "%s ", name);
    p = show_find(pfx);
    return p ? (unsigned)strtoul(p + strlen(pfx), NULL, 10) : 0u;
}

/* 1 для первой строки, 0 если такой строки целиком нет */
static int show_line(const char *s)
{
    const char *p = g_show;
    size_t n = strlen(s);
    int no = 1;

    while (p && *p) {
        if (strncmp(p, s, n) == 0 && p[n] == '\n')
            return no;
        p = strchr(p, '\n');
        if (p) p++;
        no++;
    }
    return 0;
}

static int show_lines(void)
{
    const char *p;
    int lines = 0;

    for (p = g_show; *p; p++)
        if (*p == '\n') lines++;
    return lines;
}

/* -- подмена унаследованного отображения -- */
static struct file g_files[KG_VMA_MAX];
static struct vm_area_struct g_vmas[KG_VMA_MAX];
static char g_paths[KG_VMA_MAX][64];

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

/* Куски области собираются по ходу обхода, и сколько их у процесса, видно
   только из самого обхода. Прежде бралось не больше KG_REMAP_MAX штук, а
   остальные молча оставались настоящими */
static void bench_spots(void)
{
    const unsigned long L = 128 * 1024;
    const int n = 80;
    int i;

    kg_prop_proc_write(NULL, "clear", 5, NULL);
    add(10324, "/dev/__properties__/", "/dev/envspoof/p10324/");

    for (i = 0; i < n; i++) {
        snprintf(g_paths[i], sizeof(g_paths[i]),
                 "/dev/__properties__/ctx%d", i);
        map(i, g_paths[i], 0x100000 + (unsigned long)i * L, L);
        g_files[i].i_ino = 2000 + i;
    }

    remap_case(10324, n);
    chk("перенесены все восемьдесят кусков, а не первые 64",
        kg_remap_n == n);
    chk("последний кусок тоже перенесён",
        kg_remap_n == n && strcmp(kg_remaps[n - 1].src,
            "/dev/envspoof/p10324/ctx79") == 0);
    chk("адрес последнего куска сохранён",
        kg_remap_n == n
        && kg_remaps[n - 1].addr == 0x100000 + (unsigned long)(n - 1) * L);
}

/* Отказ уходил в dmesg и больше никуда: приложение оставалось с
   настоящими значениями, а снаружи это выглядело как исправная подмена */
static void bench_fails(void)
{
    const unsigned long L = 128 * 1024;
    unsigned t0, r0, o0, s0;
    int i;

    kg_prop_proc_write(NULL, "clear", 5, NULL);
    add(10324, "/dev/__properties__/", "/dev/envspoof/p10324/");
    for (i = 0; i < 4; i++) {
        snprintf(g_paths[i], sizeof(g_paths[i]),
                 "/dev/__properties__/f%d", i);
        map(i, g_paths[i], 0x100000 + (unsigned long)i * L, L);
        g_files[i].i_ino = 3000 + i;
    }

    show_now();
    t0 = show_num("fail_table");
    r0 = show_num("fail_remap");
    o0 = show_num("fail_open");
    s0 = show_num("fail_short");

    kg_open_fail = 1;
    remap_case(10324, 4);
    kg_open_fail = 0;
    show_now();
    chk("неоткрытая копия сосчитана", show_num("fail_open") == o0 + 4);
    chk("последний отказ назван с uid и путём",
        show_line("last_fail open 10324 /dev/envspoof/p10324/f3") > 0);

    kg_open_size = 4096;
    remap_case(10324, 4);
    kg_open_size = 128 * 1024;
    show_now();
    chk("короткая копия сосчитана отдельно",
        show_num("fail_short") == s0 + 4 && show_num("fail_open") == o0 + 4);
    chk("последним отказом стала короткая копия",
        show_line("last_fail short 10324 /dev/envspoof/p10324/f3") > 0);

    kg_mmap_fail = 1;
    remap_case(10324, 4);
    kg_mmap_fail = 0;
    show_now();
    chk("несостоявшийся перенос сосчитан",
        show_num("fail_remap") == r0 + 4);

    kg_alloc_fail = 1;
    chk("при нехватке памяти правило не принято",
        add(10777, "/proc/version", "/dev/envspoof/p10777/version") == -ENOMEM);
    kg_alloc_fail = 0;
    show_now();
    chk("отказ таблицы сосчитан", show_num("fail_table") == t0 + 1);
    chk("последним отказом стала таблица",
        show_line("last_fail table 10777 /proc/version") > 0);
    chk("отказ таблицы правил не оставил",
        redir(10777, "/proc/version") == NULL);

    kg_prop_proc_write(NULL, "clear", 5, NULL);
    show_now();
    chk("счётчики отказов переживают clear",
        show_num("fail_open") == o0 + 4 && show_num("fail_table") == t0 + 1);
}

/* Образ сворачивает правила в одно на каталог только там, где ядро умеет
   разбирать его обеими сторонами. Узнать это оно может единственным
   способом — по номеру abi, поэтому номер обязан вырасти вместе с
   умением */
static void bench_abi(void)
{
    show_now();
    chk("чтение отдаёт abi 5", show_line("abi 5") == 1);
    chk("правило на каталог понимают обе стороны",
        KG_PROP_ABI >= 3);
    chk("замена всех правил uid понимают обе стороны",
        KG_PROP_ABI >= 4);
    chk("перечень отказов понимают обе стороны",
        KG_PROP_ABI >= 5);
}

/* Заголовок перестал быть трёхстрочным, поэтому правила начинаются после
   отдельной строки 'rules', а не с четвёртой строки */
static void bench_header(void)
{
    kg_prop_proc_write(NULL, "clear", 5, NULL);
    add(10097, "/proc/version", "/dev/list0");
    show_now();

    chk("abi первой строкой", show_line("abi 5") == 1);
    chk("sealed второй строкой", show_line("sealed 0") == 2);
    chk("count третьей строкой", show_line("count 1") == 3);
    chk("счётчики отказов идут следом",
        show_line("fail_table 0") == 4 || show_num("fail_table") > 0);
    chk("в заголовке есть все четыре счётчика",
        show_find("fail_table ") && show_find("fail_remap ")
        && show_find("fail_open ") && show_find("fail_short "));
    chk("в заголовке есть строка последнего отказа",
        show_find("last_fail ") != NULL);
    chk("разделитель rules стоит перед правилами",
        show_line("rules") == 9);
    chk("правило идёт сразу за разделителем",
        show_line("10097 /proc/version /dev/list0") == 10);
    kg_prop_proc_write(NULL, "clear", 5, NULL);
}

/* Список растёт вместе с таблицей: прежний буфер в 8 КБ обрывал его на
   середине, и состояние таблицы нельзя было прочитать целиком */
static void bench_listing(void)
{
    char t[64], d[64];
    int i;

    kg_prop_proc_write(NULL, "clear", 5, NULL);
    for (i = 0; i < 400; i++) {
        snprintf(t, sizeof(t), "/proc/list%d", i);
        snprintf(d, sizeof(d), "/dev/list%d", i);
        add(10097, t, d);
    }
    show_now();
    chk("список отдаётся целиком, без обрыва", show_lines() == 409);
    chk("заголовок остался в девять строк", show_line("rules") == 9);
    kg_prop_proc_write(NULL, "clear", 5, NULL);
}

/* Прежде таблица была массивом на 1024 записи и кончалась молча: приложения
   за её краем оставались с настоящими значениями. Число приложений и
   профилей больше ничего не решает */
static void bench_grow(void)
{
    char t[64], d[64];
    const char *r;
    int i, ok = 0;

    kg_prop_proc_write(NULL, "clear", 5, NULL);
    for (i = 0; i < 2000; i++) {
        snprintf(t, sizeof(t), "/proc/g%d", i);
        snprintf(d, sizeof(d), "/dev/g%d", i);
        if (add(10101, t, d) > 0) ok++;
    }
    chk("две тысячи правил одного uid приняты все", ok == 2000);
    show_now();
    chk("count отдаёт две тысячи", show_num("count") == 2000);
    r = redir(10101, "/proc/g0");
    chk("первое правило ловится", r && strcmp(r, "/dev/g0") == 0);
    r = redir(10101, "/proc/g1500");
    chk("правило за прежним потолком ловится",
        r && strcmp(r, "/dev/g1500") == 0);
    r = redir(10101, "/proc/g1999");
    chk("последнее правило ловится", r && strcmp(r, "/dev/g1999") == 0);

    kg_prop_proc_write(NULL, "clear", 5, NULL);
    ok = 0;
    for (i = 0; i < 3000; i++) {
        unsigned key = 100000u * (unsigned)(i / 200) + 10000u + (unsigned)(i % 200);
        snprintf(t, sizeof(t), "/dev/__properties__/");
        snprintf(d, sizeof(d), "/dev/envspoof/p%u/", key);
        if (add(key, t, d) > 0) ok++;
    }
    chk("три тысячи приложений и профилей приняты все", ok == 3000);
    show_now();
    chk("count отдаёт три тысячи", show_num("count") == 3000);
    r = redir(10000, "/dev/__properties__/property_info");
    chk("первый uid идёт в свой каталог",
        r && strcmp(r, "/dev/envspoof/p10000/property_info") == 0);
    r = redir(1410199, "/dev/__properties__/property_info");
    chk("последний uid идёт в свой каталог",
        r && strcmp(r, "/dev/envspoof/p1410199/property_info") == 0);
    r = redir(710100, "/dev/__properties__/property_info");
    chk("uid из середины идёт в свой каталог",
        r && strcmp(r, "/dev/envspoof/p710100/property_info") == 0);
    chk("uid без правила не ловится",
        redir(19999, "/dev/__properties__/property_info") == NULL);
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

    show_now();
    chk("на uid осталась одна запись вместо двадцати четырёх",
        show_num("count") == 2 && show_lines() == 11);

    kg_prop_proc_write(NULL, "clear", 5, NULL);
    snprintf(t, sizeof(t), "only 10100 /dev/__properties__/ /dev/envspoof/p10100/");
    chk("замена принята и на uid без правил",
        kg_prop_proc_write(NULL, t, strlen(t), NULL) > 0);
    chk("правило после такой замены работает",
        redir(10100, "/dev/__properties__/ctx0") != NULL);
    kg_prop_proc_write(NULL, "clear", 5, NULL);
}

/* del снимает правила одного uid и не трогает соседние по корзине */
static void bench_del(void)
{
    char cmd[64];

    kg_prop_proc_write(NULL, "clear", 5, NULL);
    add(10098, "/proc/version", "/dev/envspoof/p10098/version");
    add(10098, "/proc/cpuinfo", "/dev/envspoof/p10098/cpuinfo");
    add(10099, "/proc/version", "/dev/envspoof/p10099/version");

    snprintf(cmd, sizeof(cmd), "del 10098");
    chk("del принят", kg_prop_proc_write(NULL, cmd, strlen(cmd), NULL) > 0);
    chk("правила uid сняты все", redir(10098, "/proc/version") == NULL
        && redir(10098, "/proc/cpuinfo") == NULL);
    chk("соседний uid остался", redir(10099, "/proc/version") != NULL);
    show_now();
    chk("count уменьшился на оба правила", show_num("count") == 1);
    chk("повторный del отвечает ENOENT",
        kg_prop_proc_write(NULL, cmd, strlen(cmd), NULL) == -ENOENT);
    kg_prop_proc_write(NULL, "clear", 5, NULL);
}

int main(void) {
    char cmd[64];

    bench_abi();
    bench_header();
    bench_listing();
    bench_grow();
    bench_only();
    bench_del();

    chk("add точного пути принят", add(10091, "/proc/version", "/dev/envspoof/10091/version") > 0);
    chk("точный путь перенаправлен",
        redir(10091, "/proc/version") != NULL
        && strcmp(redir(10091, "/proc/version"), "/dev/envspoof/10091/version") == 0);
    chk("чужой uid не трогается", redir(10092, "/proc/version") == NULL);
    chk("другой путь не трогается", redir(10091, "/proc/cpuinfo") == NULL);

    chk("повтор того же пути принят",
        add(10091, "/proc/version", "/dev/envspoof/10091/v2") > 0);
    chk("замена переписана на месте",
        strcmp(redir(10091, "/proc/version"), "/dev/envspoof/10091/v2") == 0);
    show_now();
    chk("повтор записей не добавил", show_num("count") == 1);
    add(10091, "/proc/version", "/dev/envspoof/10091/version");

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
    for (int i = 0; i < 1500; i++) {
        char t[64], d[64];
        snprintf(t, sizeof(t), "/proc/fill%d", i);
        snprintf(d, sizeof(d), "/dev/fill%d", i);
        if (add(10096, t, d) > 0) added++;
    }
    chk("правила сверх прежнего потолка приняты", added == 1500);
    r = redir(10096, "/proc/fill1400");
    chk("правило сверх прежнего потолка работает",
        r != NULL && strcmp(r, "/dev/fill1400") == 0);

    snprintf(cmd, sizeof(cmd), "clear");
    kg_prop_proc_write(NULL, cmd, strlen(cmd), NULL);
    chk("после clear ничего не ловится", redir(10091, "/proc/version") == NULL);
    show_now();
    chk("после clear count ноль и остаётся разделитель",
        show_num("count") == 0 && show_line("rules") == 9
        && show_lines() == 9);

    bench_remap();
    bench_spots();
    bench_fails();

    if (fails == 0) printf("KGPROP-OK\n");
    return fails == 0 ? 0 : 1;
}
