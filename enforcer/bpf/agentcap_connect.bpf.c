// SPDX-License-Identifier: GPL-2.0
/*
 * AgentCap egress enforcer: cgroup/connect{4,6} + cgroup/sendmsg{4,6}.
 *
 * Attached to the cgroup of every agent pod. A socket in that cgroup may only
 * connect (TCP) or send (UDP) to destinations present in the allow LPM tries,
 * e.g. the AgentCap gateway Service IP on 8443 and cluster DNS on 53.
 * Everything else, including the cloud metadata service (169.254.169.254) and
 * every AWS API endpoint, is refused with EPERM before a packet is sent.
 *
 * Map values (allow_v4 / allow_v6):
 *   0           allow any port for this prefix
 *   1..65535    allow only this destination port
 *   0xffffffff  explicit deny (wins for this prefix even inside a wider allow)
 *
 * Refusals are counted in the deny_events LRU map; the user-space loader
 * (enforcer/loader.py) polls it and emits structured JSON deny logs.
 * config[0] == 1 switches to audit mode (log but allow) for safe rollout.
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define AC_AF_INET 2
#define AC_AF_INET6 10
#define AC_DENY_MARK 0xffffffffU

struct lpm_v4_key {
	__u32 prefixlen;
	__u32 addr; /* network byte order */
};

struct lpm_v6_key {
	__u32 prefixlen;
	__u32 addr[4]; /* network byte order */
};

struct deny_key {
	__u64 cgroup_id;
	__u32 daddr[4];
	__u16 dport;
	__u16 family;
	__u32 proto; /* 0 connect, 1 sendmsg */
};

struct deny_val {
	__u64 count;
	__u64 last_ns;
};

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 1024);
	__type(key, struct lpm_v4_key);
	__type(value, __u32);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} allow_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 1024);
	__type(key, struct lpm_v6_key);
	__type(value, __u32);
	__uint(map_flags, BPF_F_NO_PREALLOC);
} allow_v6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct deny_key);
	__type(value, struct deny_val);
} deny_events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} config SEC(".maps");

static __always_inline int port_allowed(__u32 *rule, __u16 dport)
{
	if (!rule)
		return 0;
	if (*rule == AC_DENY_MARK)
		return 0;
	return *rule == 0 || *rule == dport;
}

static __always_inline int audit_mode(void)
{
	__u32 zero = 0;
	__u32 *mode = bpf_map_lookup_elem(&config, &zero);

	return mode && *mode == 1;
}

static __always_inline void record_deny(__u32 *daddr, __u16 family, __u16 dport, __u32 proto)
{
	struct deny_key key = {};
	struct deny_val init = {};
	struct deny_val *val;

	key.cgroup_id = bpf_get_current_cgroup_id();
	key.daddr[0] = daddr[0];
	if (family == AC_AF_INET6) {
		key.daddr[1] = daddr[1];
		key.daddr[2] = daddr[2];
		key.daddr[3] = daddr[3];
	}
	key.dport = dport;
	key.family = family;
	key.proto = proto;

	val = bpf_map_lookup_elem(&deny_events, &key);
	if (val) {
		__sync_fetch_and_add(&val->count, 1);
		val->last_ns = bpf_ktime_get_ns();
		return;
	}
	init.count = 1;
	init.last_ns = bpf_ktime_get_ns();
	bpf_map_update_elem(&deny_events, &key, &init, BPF_ANY);
}

static __always_inline int check_v4(struct bpf_sock_addr *ctx, __u32 proto)
{
	struct lpm_v4_key key = {};
	__u32 daddr[4] = {};
	__u16 dport = bpf_ntohs((__u16)ctx->user_port);

	key.prefixlen = 32;
	key.addr = ctx->user_ip4;
	if (port_allowed(bpf_map_lookup_elem(&allow_v4, &key), dport))
		return 1;

	daddr[0] = ctx->user_ip4;
	record_deny(daddr, AC_AF_INET, dport, proto);
	return audit_mode() ? 1 : 0;
}

static __always_inline int check_v6(struct bpf_sock_addr *ctx, __u32 proto)
{
	struct lpm_v6_key key = {};
	__u32 daddr[4];
	__u16 dport = bpf_ntohs((__u16)ctx->user_port);

	key.prefixlen = 128;
	daddr[0] = ctx->user_ip6[0];
	daddr[1] = ctx->user_ip6[1];
	daddr[2] = ctx->user_ip6[2];
	daddr[3] = ctx->user_ip6[3];
	key.addr[0] = daddr[0];
	key.addr[1] = daddr[1];
	key.addr[2] = daddr[2];
	key.addr[3] = daddr[3];
	if (port_allowed(bpf_map_lookup_elem(&allow_v6, &key), dport))
		return 1;

	record_deny(daddr, AC_AF_INET6, dport, proto);
	return audit_mode() ? 1 : 0;
}

SEC("cgroup/connect4")
int ac_connect4(struct bpf_sock_addr *ctx)
{
	return check_v4(ctx, 0);
}

SEC("cgroup/connect6")
int ac_connect6(struct bpf_sock_addr *ctx)
{
	return check_v6(ctx, 0);
}

SEC("cgroup/sendmsg4")
int ac_sendmsg4(struct bpf_sock_addr *ctx)
{
	return check_v4(ctx, 1);
}

SEC("cgroup/sendmsg6")
int ac_sendmsg6(struct bpf_sock_addr *ctx)
{
	return check_v6(ctx, 1);
}

char LICENSE[] SEC("license") = "GPL";
