/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef RTL9617C_FE_TEST_H
#define RTL9617C_FE_TEST_H

#include <linux/atomic.h>
#include <linux/spinlock.h>
#include <linux/types.h>

struct rtl_fe;
struct rtl_fe_flow;
struct rtl_fe_port;
struct rtl_fe_binding;

/*
 * Test-only error classification and deterministic failpoints for the FE
 * driver.  CONFIG_RTL9617C_TEST_FAILPOINTS is default n and must never be set
 * in a production image.
 */
enum rtl_fe_test_cmd {
	RTL_FE_TEST_CMD_REPLACE = 0,
	RTL_FE_TEST_CMD_STATS,
	RTL_FE_TEST_CMD_DESTROY,
	RTL_FE_TEST_CMD_OTHER,
	RTL_FE_TEST_CMD_MAX,
};

enum rtl_fe_test_err {
	RTL_FE_TEST_ERR_EOPNOTSUPP = 0,
	RTL_FE_TEST_ERR_ENOENT,
	RTL_FE_TEST_ERR_EEXIST,
	RTL_FE_TEST_ERR_EAGAIN,
	RTL_FE_TEST_ERR_ENODEV,
	RTL_FE_TEST_ERR_ENOMEM,
	RTL_FE_TEST_ERR_ENOSPC,
	RTL_FE_TEST_ERR_EINVAL,
	RTL_FE_TEST_ERR_EIO,
	RTL_FE_TEST_ERR_EBUSY,
	RTL_FE_TEST_ERR_EOVERFLOW,
	RTL_FE_TEST_ERR_EFAULT,
	RTL_FE_TEST_ERR_OTHER,
	RTL_FE_TEST_ERR_MAX,
};

enum rtl_fe_test_stage {
	RTL_FE_TEST_STAGE_CB_TYPE = 0,
	RTL_FE_TEST_STAGE_CB_NO_META,
	RTL_FE_TEST_STAGE_CB_PORT_MISMATCH,
	RTL_FE_TEST_STAGE_CB_PORT_RETIRED,
	RTL_FE_TEST_STAGE_CB_DISABLED,
	RTL_FE_TEST_STAGE_CB_UNSUPPORTED_CMD,
	RTL_FE_TEST_STAGE_LOOKUP_FAST_STATS,
	RTL_FE_TEST_STAGE_LOOKUP_FAST_DESTROY,
	RTL_FE_TEST_STAGE_PARSE_PREPARE,
	RTL_FE_TEST_STAGE_PARSE_FINISH,
	RTL_FE_TEST_STAGE_INSTALL,
	RTL_FE_TEST_STAGE_DESTROY_LOOKUP,
	RTL_FE_TEST_STAGE_DESTROY_DELETING,
	RTL_FE_TEST_STAGE_DESTROY_OWNER,
	RTL_FE_TEST_STAGE_DESTROY_DELETE,
	RTL_FE_TEST_STAGE_STATS_LOOKUP,
	RTL_FE_TEST_STAGE_STATS_READ,
	RTL_FE_TEST_STAGE_DEFAULT,
	RTL_FE_TEST_STAGE_MAX,
};

enum rtl_fe_test_point {
	/* Armed through the persistent global node before a bind/probe. */
	RTL_FE_TEST_PT_CREATE_SAVED = 0,
	RTL_FE_TEST_PT_CREATE_HASH,
	RTL_FE_TEST_PT_CREATE_DMA,
	RTL_FE_TEST_PT_CREATE_BRIDGE,
	RTL_FE_TEST_PT_CREATE_NETDEV_NOTIFIER,
	RTL_FE_TEST_PT_CREATE_NETEVENT_NOTIFIER,
	RTL_FE_TEST_PT_PROBE_PORTS,
	/* Runtime points live in struct rtl_fe. */
	RTL_FE_TEST_PT_PREPARE,
	RTL_FE_TEST_PT_RESTORE,
	RTL_FE_TEST_PT_DISABLE,
	RTL_FE_TEST_PT_CLS_EXIT,
	RTL_FE_TEST_PT_CLS_FLUSH,
	RTL_FE_TEST_PT_POL3_CLEAR,
	RTL_FE_TEST_PT_DELETE_ENTRY,
	RTL_FE_TEST_PT_DELETE_CACHE,
	RTL_FE_TEST_PT_CLEANUP_WORK,
	RTL_FE_TEST_PT_TUNNEL_EIF_ALLOC,
	RTL_FE_TEST_PT_TUNNEL_CONTROL_WRITE,
	RTL_FE_TEST_PT_TUNNEL_CONTENT_WRITE,
	RTL_FE_TEST_PT_TUNNEL_CONTENT2_WRITE,
	RTL_FE_TEST_PT_TUNNEL_CONTROL_FREE,
	RTL_FE_TEST_PT_TUNNEL_CONTENT_FREE,
	RTL_FE_TEST_PT_TUNNEL_CONTENT2_FREE,
	RTL_FE_TEST_PT_TUNNEL_EIF_FREE,
	RTL_FE_TEST_PT_TUNNEL_CLS_WRITE,
	RTL_FE_TEST_PT_TUNNEL_CLS_MARK,
	RTL_FE_TEST_PT_CLS_CLEAR_PAIR,
	RTL_FE_TEST_PT_MAX,
};

#define RTL_FE_TEST_PROBE_POINT_COUNT RTL_FE_TEST_PT_PREPARE

#if IS_ENABLED(CONFIG_RTL9617C_TEST_FAILPOINTS)
#define RTL_FE_TEST_MARK_RING		64
#define RTL_FE_TEST_MARK_LEN		96
#define RTL_FE_TEST_EEXIST_RING		32
#define RTL_FE_TEST_PARSE_LINE_BASE	2000
#define RTL_FE_TEST_PARSE_LINE_COUNT	1024

struct rtl_fe_rule;

struct rtl_fe_test_point_state {
	bool enabled;
	u32 fail_nth;
	u32 fail_count;
	int fail_errno;
	u64 hits;
	u64 injected;
	u64 seq;
};

struct rtl_fe_test_mark_entry {
	u64 seq;
	u64 ts_ns;
	char msg[RTL_FE_TEST_MARK_LEN];
};

enum rtl_fe_test_eexist_source {
	RTL_FE_TEST_EEXIST_COOKIE = 0,
	RTL_FE_TEST_EEXIST_HASH_CRC,
	RTL_FE_TEST_EEXIST_RHASHTABLE,
	RTL_FE_TEST_EEXIST_SRC_MAX,
};

struct rtl_fe_test_eexist_entry {
	u64 seq;
	u64 cookie;
	u64 jiffies;
	u32 crc32;
	u32 hash_index;
	u32 source[4];
	u32 destination[4];
	u16 crc16;
	u16 sport;
	u16 dport;
	u16 llid;
	u8 proto;
	u8 kind;
	u8 ingress;
	u8 profile;
	u8 mask;
	u8 source_type;
	int err;
	u64 existing_jiffies;
	u64 existing_age_jiffies;
	u64 existing_cookie;
	u64 existing_owner_cookie;
	u64 existing_gen;
	u64 existing_binding_id;
	u64 request_binding_id;
	u32 existing_input_source;
	u32 existing_output_source;
	u32 request_input_source;
	u32 request_output_source;
	u8 existing_deleting;
	u8 existing_hashed;
};

struct rtl_fe_test {
	struct rtl_fe *fe;
	bool initialized;
	spinlock_t lock;
	struct rtl_fe_test_point_state points[RTL_FE_TEST_PT_MAX];
	atomic64_t stats[RTL_FE_TEST_CMD_MAX][RTL_FE_TEST_STAGE_MAX]
			[RTL_FE_TEST_ERR_MAX];
	atomic64_t cmd_calls[RTL_FE_TEST_CMD_MAX];
	atomic64_t cmd_ok[RTL_FE_TEST_CMD_MAX];
	int last_tunnel_index;
	char last[192];
	u32 mark_head;
	u32 mark_count;
	u64 mark_seq;
	struct rtl_fe_test_mark_entry marks[RTL_FE_TEST_MARK_RING];
	u32 eexist_head;
	u32 eexist_count;
	u64 eexist_seq;
	struct rtl_fe_test_eexist_entry eexists[RTL_FE_TEST_EEXIST_RING];
	atomic64_t binding_seq;
	atomic64_t binding_flush_calls;
	atomic64_t binding_flush_fail;
	atomic64_t binding_flush_deleted;
	atomic64_t binding_release_calls;
	atomic64_t binding_release_fail;
	atomic64_t destroy_skip_found_other_owner;
	atomic64_t destroy_skip_not_found;
	atomic64_t parse_eop_total;
	atomic64_t parse_eop_kind[3];
	atomic64_t parse_eop_ip[5];
	atomic64_t parse_eop_line[RTL_FE_TEST_PARSE_LINE_COUNT];
	u64 binding_flush_last_jiffies;
	u64 binding_release_last_jiffies;
	u64 binding_flush_last_binding_id;
	u64 binding_release_last_binding_id;
	u32 binding_flush_last_port;
	u32 binding_release_last_port;
	u32 binding_flush_last_deleted;
	int binding_flush_last_ret;
	int binding_release_last_ret;
};

void rtl_fe_test_state_init(struct rtl_fe *fe);
void rtl_fe_test_global_init(void);
void rtl_fe_test_global_exit(void);
void rtl_fe_test_debugfs_init(struct rtl_fe *fe);
int rtl_fe_test_fail(struct rtl_fe *fe, enum rtl_fe_test_point point,
		     int default_errno);
void rtl_fe_test_err(struct rtl_fe *fe, enum rtl_fe_test_cmd cmd,
		     enum rtl_fe_test_stage stage, int err);
enum rtl_fe_test_cmd rtl_fe_test_cmd_enter(struct rtl_fe *fe, int command);
void rtl_fe_test_cmd_ok(struct rtl_fe *fe, enum rtl_fe_test_cmd cmd);
void rtl_fe_test_mark(struct rtl_fe *fe, const char *fmt, ...);
void rtl_fe_test_eexist(struct rtl_fe *fe, const struct rtl_fe_rule *data,
			const struct rtl_fe_flow *existing,
			unsigned long cookie, unsigned int hash_index,
			u32 crc32, u16 crc16,
			enum rtl_fe_test_eexist_source source, int err);
void rtl_fe_test_binding_init(struct rtl_fe *fe,
			      struct rtl_fe_binding *binding);
void rtl_fe_test_binding_flush(struct rtl_fe *fe, struct rtl_fe_port *port,
			       struct rtl_fe_binding *binding,
			       unsigned int deleted, int ret);
void rtl_fe_test_block_release(struct rtl_fe *fe, struct rtl_fe_port *port,
			       struct rtl_fe_binding *binding, int ret);
void rtl_fe_test_destroy_skip(struct rtl_fe *fe, bool found);

/* Hooks in fe_main.c so the debugfs test command can drive real paths. */
int rtl_fe_test_disable(struct rtl_fe *fe);
int rtl_fe_test_enable(struct rtl_fe *fe);

#define RTL_FE_TEST_FAIL(fe, point, err) \
	rtl_fe_test_fail((fe), (point), (err))
#define RTL_FE_TEST_CB_DECL(cmd, stage) \
	enum rtl_fe_test_cmd cmd; enum rtl_fe_test_stage stage
#define RTL_FE_TEST_CB_ENTER(fe, cls, cmd) \
	do { (cmd) = rtl_fe_test_cmd_enter((fe), (cls)->command); } while (0)
#define RTL_FE_TEST_CB_ENTER_CLS(fe, cond, cls, cmd) \
	do { \
		(cmd) = rtl_fe_test_cmd_enter((fe), \
					     (cond) ? (cls)->command : -1); \
	} while (0)
#define RTL_FE_TEST_CB_ENTER_OTHER(fe, cmd) \
	do { (cmd) = rtl_fe_test_cmd_enter((fe), -1); } while (0)
#define RTL_FE_TEST_STAGE(stage, value) \
	do { (stage) = (value); } while (0)
#define RTL_FE_TEST_OK_RETURN(fe, cmd) \
	do { rtl_fe_test_cmd_ok((fe), (cmd)); return 0; } while (0)
#define RTL_FE_TEST_ERR_RETURN(fe, cmd, stage, err) \
	do { \
		int __test_err = (err); \
		rtl_fe_test_err((fe), (cmd), (stage), __test_err); \
		return __test_err; \
	} while (0)
#define RTL_FE_TEST_FINISH(fe, cmd, stage, ret) \
	do { \
		int __test_ret = (ret); \
		if (__test_ret) \
			rtl_fe_test_err((fe), (cmd), (stage), __test_ret); \
		else \
			rtl_fe_test_cmd_ok((fe), (cmd)); \
	} while (0)
#define RTL_FE_TEST_MARK(fe, fmt, ...) \
	rtl_fe_test_mark((fe), (fmt), ##__VA_ARGS__)
#define RTL_FE_TEST_EEXIST(fe, data, existing, cookie, index, crc32, crc16, source, err) \
	rtl_fe_test_eexist((fe), (data), (existing), (cookie), (index), \
			   (crc32), (crc16), (source), (err))
#define RTL_FE_TEST_BINDING_INIT(fe, binding) \
	rtl_fe_test_binding_init((fe), (binding))
#define RTL_FE_TEST_BINDING_FLUSH(fe, port, binding, deleted, ret) \
	rtl_fe_test_binding_flush((fe), (port), (binding), (deleted), (ret))
#define RTL_FE_TEST_BLOCK_RELEASE(fe, port, binding, ret) \
	rtl_fe_test_block_release((fe), (port), (binding), (ret))
#define RTL_FE_TEST_DESTROY_SKIP(fe, found) \
	rtl_fe_test_destroy_skip((fe), (found))
#define RTL_FE_TEST_PARSE_EOPNOTSUPP(data) \
	do { \
		(data)->parse_fail_line = __LINE__; \
		return -EOPNOTSUPP; \
	} while (0)
#else
#define RTL_FE_TEST_FAIL(fe, point, err) (0)
#define RTL_FE_TEST_CB_DECL(cmd, stage)
#define RTL_FE_TEST_CB_ENTER(fe, cls, cmd) do { } while (0)
#define RTL_FE_TEST_CB_ENTER_CLS(fe, cond, cls, cmd) do { } while (0)
#define RTL_FE_TEST_CB_ENTER_OTHER(fe, cmd) do { } while (0)
#define RTL_FE_TEST_STAGE(stage, value) do { } while (0)
#define RTL_FE_TEST_OK_RETURN(fe, cmd) return 0
#define RTL_FE_TEST_ERR_RETURN(fe, cmd, stage, err) do { return (err); } while (0)
#define RTL_FE_TEST_FINISH(fe, cmd, stage, ret) do { } while (0)
#define RTL_FE_TEST_MARK(fe, fmt, ...) do { } while (0)
#define RTL_FE_TEST_EEXIST(fe, data, existing, cookie, index, crc32, crc16, source, err) \
	do { } while (0)
#define RTL_FE_TEST_BINDING_INIT(fe, binding) do { } while (0)
#define RTL_FE_TEST_BINDING_FLUSH(fe, port, binding, deleted, ret) do { } while (0)
#define RTL_FE_TEST_BLOCK_RELEASE(fe, port, binding, ret) do { } while (0)
#define RTL_FE_TEST_DESTROY_SKIP(fe, found) do { } while (0)
#define RTL_FE_TEST_PARSE_EOPNOTSUPP(data) do { return -EOPNOTSUPP; } while (0)

static inline void rtl_fe_test_state_init(struct rtl_fe *fe) { }
static inline void rtl_fe_test_global_init(void) { }
static inline void rtl_fe_test_global_exit(void) { }
static inline void rtl_fe_test_debugfs_init(struct rtl_fe *fe) { }
#endif

#endif /* RTL9617C_FE_TEST_H */
