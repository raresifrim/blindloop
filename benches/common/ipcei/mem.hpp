// Copyright (c) 2026 Rares Ifrim, National University of Science and Technology POLITEHNICA Bucharest.
// All rights reserved.
//
// mem.hpp — peak heap memory of each node of the protocol.
//
// The benches run the three end zones and the central node in one process. To report what
// each node would hold on its own, every heap block is charged to the node on whose behalf
// it was allocated (mem/preload.c, loaded with LD_PRELOAD by run.sh --mem; without it
// everything here is a no-op and Active() is false):
//
//   common     what every node holds: the scheme's context (parameters, NTT tables)
//   end zones  what each end zone holds: the shared secret key and MAC key
//   passenger, driver, ign, central
//              the node's own keys and objects, and everything its protocol steps allocate
//              (Participant::timed and the transfers of net.cpp set the tag)
//   other      the provisioner (key generation) and the harness itself: not a node
//
// A node's peak is  common [+ end zones] + the peak of its own bytes.  During provisioning
// (Setup) only the bytes still alive at the end count: a node receives its keys, it does not
// generate them. Lazily built tables are charged to the node that first needs them.
#pragma once

#include <cstdio>
#include <cstring>
#include <functional>

#if defined(__linux__)
extern "C" {
int blindloop_mem_tag(int) __attribute__((weak));
void blindloop_mem_freeze(int) __attribute__((weak));
void blindloop_mem_read(int, long long*, long long*) __attribute__((weak));
}
#endif

namespace ipcei {
namespace mem {

enum Tag { Other = 0, Common, EndZones, Passenger, Driver, Ign, Central, kTags };

#if defined(__linux__)
inline bool Active() { return blindloop_mem_tag != nullptr; }
#else
inline bool Active() { return false; }
#endif

/// Called after every change of tag: a library with its own memory pool (SEAL) switches to
/// the pool of that tag here, so that one node does not reuse another node's blocks.
inline std::function<void(int)>& OnTag() {
	static std::function<void(int)> f;
	return f;
}

/// Sets the current tag; returns the previous one (a negative tag only asks).
inline int Set(int tag) {
#if defined(__linux__)
	if (!Active()) return Other;
	const int prev = blindloop_mem_tag(tag);
	if (tag >= 0 && prev != tag && OnTag()) OnTag()(tag);
	return prev;
#else
	(void)tag;
	return Other;
#endif
}

/// The tag for the duration of a scope (a protocol step).
class Scope {
public:
	explicit Scope(Tag t) : prev_(Active() ? Set(t) : -1) {}
	~Scope() {
		if (prev_ >= 0) Set(prev_);
	}
	Scope(const Scope&) = delete;
	Scope& operator=(const Scope&) = delete;

private:
	int prev_;
};

/// One-time provisioning: To(tag) names the holder of what the following statements leave
/// behind; their working memory is not counted. Done() (or the destructor) ends it.
class Setup {
public:
	Setup() {
#if defined(__linux__)
		if (Active()) blindloop_mem_freeze(1);
#endif
	}
	~Setup() { Done(); }
	void To(Tag t) {
		if (!done_) Set(t);
	}
	void Done() {
		if (done_) return;
		done_ = true;
		Set(Other);
#if defined(__linux__)
		if (Active()) blindloop_mem_freeze(0);
#endif
	}
	Setup(const Setup&) = delete;
	Setup& operator=(const Setup&) = delete;

private:
	bool done_ = false;
};

struct Usage {
	long long live = 0, peak = 0;
};

inline Usage Read(Tag t) {
	Usage u;
#if defined(__linux__)
	if (Active()) blindloop_mem_read(t, &u.live, &u.peak);
#else
	(void)t;
#endif
	return u;
}

/// Peak resident set of the whole process (all nodes, the harness, the ZK library), bytes.
inline long long ProcessPeakRss() {
	long long kb = 0;
	if (FILE* f = std::fopen("/proc/self/status", "r")) {
		char line[256];
		while (std::fgets(line, sizeof line, f))
			if (std::strncmp(line, "VmHWM:", 6) == 0) std::sscanf(line + 6, "%lld", &kb);
		std::fclose(f);
	}
	return kb * 1024;
}

}  // namespace mem
}  // namespace ipcei
