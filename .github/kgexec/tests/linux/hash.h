#ifndef KG_STUB_HASH_H
#define KG_STUB_HASH_H
#include "stub.h"

#define hash_32(v, b) ((u32)(v) & ((1u << (b)) - 1))
#endif
