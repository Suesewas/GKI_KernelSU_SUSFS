#!/bin/sh
set -e
cd "$(dirname "$0")"
sed 's|^#include <linux/\(.*\)\.h>$|#include "linux/\1.h"|' ../../kg_cred.c \
    | grep -v "^#define pr_fmt" > kg_cred_body.c
cc -I. -std=gnu11 -O1 -Wno-unused-function -o kg_cred_bench kg_cred_bench.c
./kg_cred_bench
rm -f kg_cred_body.c kg_cred_bench
