// Copyright (c) 2026 Rares Ifrim, National University of Science and Technology POLITEHNICA Bucharest.
// All rights reserved.
//
// preload.c — per-node heap accounting for the blindloop benches (Linux with glibc).
//
// The benches run the four nodes of the protocol in one process, so the process's memory
// says nothing about one node. This library, loaded with LD_PRELOAD (run.sh --mem), replaces
// the malloc family: every block carries the tag that was current when it was allocated
// (ipcei/mem.hpp: other, common, end zones, passenger, driver, ign, central), and the
// library keeps, per tag, the bytes alive and their peak. A block stays with its tag until
// it is freed, whoever frees it. Counted: the bytes requested from malloc (C++ new included),
// not the allocator's own overhead, the stack, static data or code.
//
// Each block is preceded by a 16-byte header (size, distance to the block glibc returned,
// tag); aligned blocks get the header in their alignment padding. The benches used for the
// time measurements run without this library and do not contain it.
#define _GNU_SOURCE
#include <errno.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

extern void* __libc_malloc(size_t);
extern void* __libc_realloc(void*, size_t);
extern void* __libc_memalign(size_t, size_t);
extern void __libc_free(void*);

enum { kTags = 8, kHdr = 16, kMagic = 0xB10D };
typedef struct {
	uint64_t size;   // bytes requested
	uint32_t off;    // user pointer - glibc pointer
	uint16_t tag;
	uint16_t magic;
} Hdr;
_Static_assert(sizeof(Hdr) == kHdr, "header size");

static _Atomic int g_tag;     // tag of new blocks
static _Atomic int g_frozen;  // provisioning: peaks are not updated (blindloop_mem_freeze)
static _Atomic long long g_live[kTags], g_peak[kTags];

static void raise_peak(int tag, long long v) {
	long long p = atomic_load(&g_peak[tag]);
	while (v > p && !atomic_compare_exchange_weak(&g_peak[tag], &p, v)) {}
}

static void charge(int tag, long long n) {
	const long long v = atomic_fetch_add(&g_live[tag], n) + n;
	if (n > 0 && !atomic_load(&g_frozen)) raise_peak(tag, v);
}

static void* finish(void* base, size_t off, size_t n) {
	if (!base) return NULL;
	char* u = (char*)base + off;
	Hdr* h = (Hdr*)(u - kHdr);
	const int tag = atomic_load(&g_tag);
	h->size = n;
	h->off = (uint32_t)off;
	h->tag = (uint16_t)tag;
	h->magic = kMagic;
	charge(tag, (long long)n);
	return u;
}

static Hdr* header(void* u) {
	Hdr* h = (Hdr*)((char*)u - kHdr);
	return h->magic == kMagic ? h : NULL;  // NULL: not one of our blocks
}

void* malloc(size_t n) {
	if (n > SIZE_MAX - kHdr) {
		errno = ENOMEM;
		return NULL;
	}
	return finish(__libc_malloc(n + kHdr), kHdr, n);
}

void free(void* u) {
	if (!u) return;
	Hdr* h = header(u);
	if (!h) {
		__libc_free(u);
		return;
	}
	h->magic = 0;
	charge(h->tag, -(long long)h->size);
	__libc_free((char*)u - h->off);
}

void* calloc(size_t a, size_t b) {
	size_t n;
	if (__builtin_mul_overflow(a, b, &n)) {
		errno = ENOMEM;
		return NULL;
	}
	void* p = malloc(n);
	if (p) memset(p, 0, n);
	return p;
}

void* realloc(void* u, size_t n) {
	if (!u) return malloc(n);
	if (n == 0) {
		free(u);
		return NULL;
	}
	Hdr* h = header(u);
	if (!h) return __libc_realloc(u, n);
	if (h->off == kHdr && n <= SIZE_MAX - kHdr) {  // plain block: let glibc grow it in place
		const int tag = h->tag;
		const long long old = (long long)h->size;
		void* b = __libc_realloc((char*)u - kHdr, n + kHdr);
		if (!b) return NULL;
		charge(tag, -old);
		return finish(b, kHdr, n);
	}
	void* p = malloc(n);
	if (!p) return NULL;
	memcpy(p, u, h->size < n ? h->size : n);
	free(u);
	return p;
}

void* memalign(size_t align, size_t n) {
	if (align <= kHdr) return malloc(n);
	if (n > SIZE_MAX - align || align > UINT32_MAX) {
		errno = ENOMEM;
		return NULL;
	}
	return finish(__libc_memalign(align, n + align), align, n);
}

void* aligned_alloc(size_t align, size_t n) { return memalign(align, n); }

int posix_memalign(void** out, size_t align, size_t n) {
	if (align < sizeof(void*) || (align & (align - 1))) return EINVAL;
	void* p = memalign(align, n);
	if (!p) return ENOMEM;
	*out = p;
	return 0;
}

void* valloc(size_t n) { return memalign((size_t)sysconf(_SC_PAGESIZE), n); }

void* pvalloc(size_t n) {
	const size_t page = (size_t)sysconf(_SC_PAGESIZE);
	return memalign(page, (n + page - 1) / page * page);
}

size_t malloc_usable_size(void* u) {
	if (!u) return 0;
	Hdr* h = header(u);
	return h ? (size_t)h->size : 0;
}

// ---- the interface of ipcei/mem.hpp ----

/// Sets the tag of the blocks allocated from now on; returns the previous one.
int blindloop_mem_tag(int tag) {
	if (tag < 0 || tag >= kTags) return atomic_load(&g_tag);
	return atomic_exchange(&g_tag, tag);
}

/// on: the peaks stop following the live bytes (one-time provisioning, whose working memory
/// is the provisioner's, not the node's). off: every peak is raised to the bytes alive now.
void blindloop_mem_freeze(int on) {
	atomic_store(&g_frozen, on != 0);
	if (!on)
		for (int t = 0; t < kTags; ++t) raise_peak(t, atomic_load(&g_live[t]));
}

void blindloop_mem_read(int tag, long long* live, long long* peak) {
	*live = *peak = 0;
	if (tag < 0 || tag >= kTags) return;
	*live = atomic_load(&g_live[tag]);
	*peak = atomic_load(&g_peak[tag]);
}
