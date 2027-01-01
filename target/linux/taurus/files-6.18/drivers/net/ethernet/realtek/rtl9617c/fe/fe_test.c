// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Test-only error classification, deterministic failpoints and synthetic
 * trigger commands for the RTL9617C flow engine.  Compiled only when
 * CONFIG_RTL9617C_TEST_FAILPOINTS is enabled; injection is disabled by default
 * and all failpoints are count-only until explicitly armed through debugfs.
 */
#include <linux/atomic.h>
#include <linux/debugfs.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/in.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/kstrtox.h>
#include <linux/ktime.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/workqueue.h>
#include <net/pkt_cls.h>

#include "fe_priv.h"
#include "fe_tunnel.h"
#include "fe_test.h"

struct rtl_fe_test_point_meta {
	const char *name;
};

static const struct rtl_fe_test_point_meta
rtl_fe_test_point_meta[RTL_FE_TEST_PT_MAX] = {
	[RTL_FE_TEST_PT_CREATE_SAVED] = { "create_saved" },
	[RTL_FE_TEST_PT_CREATE_HASH] = { "create_hash" },
	[RTL_FE_TEST_PT_CREATE_DMA] = { "create_dma" },
	[RTL_FE_TEST_PT_CREATE_BRIDGE] = { "create_bridge" },
	[RTL_FE_TEST_PT_CREATE_NETDEV_NOTIFIER] = { "create_netdev_notifier" },
	[RTL_FE_TEST_PT_CREATE_NETEVENT_NOTIFIER] = { "create_netevent_notifier" },
	[RTL_FE_TEST_PT_PROBE_PORTS] = { "probe_ports" },
	[RTL_FE_TEST_PT_PREPARE] = { "prepare" },
	[RTL_FE_TEST_PT_RESTORE] = { "restore" },
	[RTL_FE_TEST_PT_DISABLE] = { "disable" },
	[RTL_FE_TEST_PT_CLS_EXIT] = { "cls_exit" },
	[RTL_FE_TEST_PT_CLS_FLUSH] = { "cls_flush" },
	[RTL_FE_TEST_PT_POL3_CLEAR] = { "pol3_clear" },
	[RTL_FE_TEST_PT_DELETE_ENTRY] = { "delete_entry" },
	[RTL_FE_TEST_PT_DELETE_CACHE] = { "delete_cache" },
	[RTL_FE_TEST_PT_CLEANUP_WORK] = { "cleanup_work" },
	[RTL_FE_TEST_PT_TUNNEL_EIF_ALLOC] = { "tunnel_eif_alloc" },
	[RTL_FE_TEST_PT_TUNNEL_CONTROL_WRITE] = { "tunnel_control_write" },
	[RTL_FE_TEST_PT_TUNNEL_CONTENT_WRITE] = { "tunnel_content_write" },
	[RTL_FE_TEST_PT_TUNNEL_CONTENT2_WRITE] = { "tunnel_content2_write" },
	[RTL_FE_TEST_PT_TUNNEL_CONTROL_FREE] = { "tunnel_control_free" },
	[RTL_FE_TEST_PT_TUNNEL_CONTENT_FREE] = { "tunnel_content_free" },
	[RTL_FE_TEST_PT_TUNNEL_CONTENT2_FREE] = { "tunnel_content2_free" },
	[RTL_FE_TEST_PT_TUNNEL_EIF_FREE] = { "tunnel_eif_free" },
	[RTL_FE_TEST_PT_TUNNEL_CLS_WRITE] = { "tunnel_cls_write" },
	[RTL_FE_TEST_PT_TUNNEL_CLS_MARK] = { "tunnel_cls_mark" },
	[RTL_FE_TEST_PT_CLS_CLEAR_PAIR] = { "cls_clear_pair" },
};

static DEFINE_SPINLOCK(rtl_fe_test_global_lock);
static struct rtl_fe_test_point_state
	rtl_fe_test_global_points[RTL_FE_TEST_PROBE_POINT_COUNT];
static struct dentry *rtl_fe_test_global_dir;
static atomic_t rtl_fe_test_nonce = ATOMIC_INIT(1);

static char *rtl_fe_test_next_token(char **cursor)
{
	char *token;

	while ((token = strsep(cursor, " \t")) && !*token)
		;
	return token;
}

static bool rtl_fe_test_point_is_global(enum rtl_fe_test_point point)
{
	return point < RTL_FE_TEST_PROBE_POINT_COUNT;
}

static int rtl_fe_test_do_fail(struct rtl_fe_test_point_state *point,
			       int default_errno)
{
	point->hits++;
	if (!point->enabled)
		return 0;
	point->seq++;
	if (point->seq < point->fail_nth)
		return 0;
	if (point->fail_count && point->injected >= point->fail_count)
		return 0;
	point->injected++;
	return point->fail_errno ? point->fail_errno : default_errno;
}

void rtl_fe_test_state_init(struct rtl_fe *fe)
{
	if (!fe)
		return;
	spin_lock_init(&fe->test.lock);
	fe->test.fe = fe;
	fe->test.last_tunnel_index = -1;
	atomic64_set(&fe->test.binding_seq, 0);
	fe->test.initialized = true;
}

int rtl_fe_test_fail(struct rtl_fe *fe, enum rtl_fe_test_point point,
		     int default_errno)
{
	unsigned long flags;
	int ret;

	if ((unsigned int)point >= RTL_FE_TEST_PT_MAX)
		return 0;

	if (rtl_fe_test_point_is_global(point)) {
		spin_lock_irqsave(&rtl_fe_test_global_lock, flags);
		ret = rtl_fe_test_do_fail(&rtl_fe_test_global_points[point],
					  default_errno);
		spin_unlock_irqrestore(&rtl_fe_test_global_lock, flags);
		return ret;
	}

	if (!fe || !fe->test.initialized)
		return 0;

	spin_lock_irqsave(&fe->test.lock, flags);
	ret = rtl_fe_test_do_fail(&fe->test.points[point], default_errno);
	spin_unlock_irqrestore(&fe->test.lock, flags);
	return ret;
}

static enum rtl_fe_test_err rtl_fe_test_errno_index(int err)
{
	if (err >= 0)
		return RTL_FE_TEST_ERR_OTHER;

	switch (err) {
	case -EOPNOTSUPP:
		return RTL_FE_TEST_ERR_EOPNOTSUPP;
	case -ENOENT:
		return RTL_FE_TEST_ERR_ENOENT;
	case -EEXIST:
		return RTL_FE_TEST_ERR_EEXIST;
	case -EAGAIN:
		return RTL_FE_TEST_ERR_EAGAIN;
	case -ENODEV:
		return RTL_FE_TEST_ERR_ENODEV;
	case -ENOMEM:
		return RTL_FE_TEST_ERR_ENOMEM;
	case -ENOSPC:
		return RTL_FE_TEST_ERR_ENOSPC;
	case -EINVAL:
		return RTL_FE_TEST_ERR_EINVAL;
	case -EIO:
		return RTL_FE_TEST_ERR_EIO;
	case -EBUSY:
		return RTL_FE_TEST_ERR_EBUSY;
	case -EOVERFLOW:
		return RTL_FE_TEST_ERR_EOVERFLOW;
	case -EFAULT:
		return RTL_FE_TEST_ERR_EFAULT;
	default:
		return RTL_FE_TEST_ERR_OTHER;
	}
}

static const char * const rtl_fe_test_err_names[RTL_FE_TEST_ERR_MAX] = {
	[RTL_FE_TEST_ERR_EOPNOTSUPP] = "EOPNOTSUPP",
	[RTL_FE_TEST_ERR_ENOENT] = "ENOENT",
	[RTL_FE_TEST_ERR_EEXIST] = "EEXIST",
	[RTL_FE_TEST_ERR_EAGAIN] = "EAGAIN",
	[RTL_FE_TEST_ERR_ENODEV] = "ENODEV",
	[RTL_FE_TEST_ERR_ENOMEM] = "ENOMEM",
	[RTL_FE_TEST_ERR_ENOSPC] = "ENOSPC",
	[RTL_FE_TEST_ERR_EINVAL] = "EINVAL",
	[RTL_FE_TEST_ERR_EIO] = "EIO",
	[RTL_FE_TEST_ERR_EBUSY] = "EBUSY",
	[RTL_FE_TEST_ERR_EOVERFLOW] = "EOVERFLOW",
	[RTL_FE_TEST_ERR_EFAULT] = "EFAULT",
	[RTL_FE_TEST_ERR_OTHER] = "OTHER",
};

static const char * const rtl_fe_test_cmd_names[RTL_FE_TEST_CMD_MAX] = {
	"REPLACE", "STATS", "DESTROY", "OTHER",
};

static const char * const
rtl_fe_test_stage_names[RTL_FE_TEST_STAGE_MAX] = {
	[RTL_FE_TEST_STAGE_CB_TYPE] = "cb_type",
	[RTL_FE_TEST_STAGE_CB_NO_META] = "cb_no_meta",
	[RTL_FE_TEST_STAGE_CB_PORT_MISMATCH] = "cb_port_mismatch",
	[RTL_FE_TEST_STAGE_CB_PORT_RETIRED] = "cb_port_retired",
	[RTL_FE_TEST_STAGE_CB_DISABLED] = "cb_disabled",
	[RTL_FE_TEST_STAGE_CB_UNSUPPORTED_CMD] = "cb_unsupported_cmd",
	[RTL_FE_TEST_STAGE_LOOKUP_FAST_STATS] = "lookup_fast_stats",
	[RTL_FE_TEST_STAGE_LOOKUP_FAST_DESTROY] = "lookup_fast_destroy",
	[RTL_FE_TEST_STAGE_PARSE_PREPARE] = "parse_prepare",
	[RTL_FE_TEST_STAGE_PARSE_FINISH] = "parse_finish",
	[RTL_FE_TEST_STAGE_INSTALL] = "install",
	[RTL_FE_TEST_STAGE_DESTROY_LOOKUP] = "destroy_lookup",
	[RTL_FE_TEST_STAGE_DESTROY_DELETING] = "destroy_deleting",
	[RTL_FE_TEST_STAGE_DESTROY_OWNER] = "destroy_owner",
	[RTL_FE_TEST_STAGE_DESTROY_DELETE] = "destroy_delete",
	[RTL_FE_TEST_STAGE_STATS_LOOKUP] = "stats_lookup",
	[RTL_FE_TEST_STAGE_STATS_READ] = "stats_read",
	[RTL_FE_TEST_STAGE_DEFAULT] = "default",
};

static const char *rtl_fe_test_stage_class(enum rtl_fe_test_stage stage)
{
	switch (stage) {
	case RTL_FE_TEST_STAGE_CB_TYPE:
	case RTL_FE_TEST_STAGE_CB_NO_META:
	case RTL_FE_TEST_STAGE_CB_PORT_MISMATCH:
	case RTL_FE_TEST_STAGE_CB_PORT_RETIRED:
	case RTL_FE_TEST_STAGE_CB_DISABLED:
	case RTL_FE_TEST_STAGE_CB_UNSUPPORTED_CMD:
		return "skip";
	case RTL_FE_TEST_STAGE_LOOKUP_FAST_STATS:
	case RTL_FE_TEST_STAGE_LOOKUP_FAST_DESTROY:
	case RTL_FE_TEST_STAGE_DESTROY_LOOKUP:
	case RTL_FE_TEST_STAGE_DESTROY_DELETING:
	case RTL_FE_TEST_STAGE_DESTROY_OWNER:
	case RTL_FE_TEST_STAGE_STATS_LOOKUP:
		return "state";
	case RTL_FE_TEST_STAGE_PARSE_PREPARE:
	case RTL_FE_TEST_STAGE_PARSE_FINISH:
		return "parse";
	default:
		return "fail";
	}
}

void rtl_fe_test_err(struct rtl_fe *fe, enum rtl_fe_test_cmd cmd,
		     enum rtl_fe_test_stage stage, int err)
{
	enum rtl_fe_test_err idx;

	if (!fe || !fe->test.initialized || err >= 0)
		return;
	if ((unsigned int)cmd >= RTL_FE_TEST_CMD_MAX)
		cmd = RTL_FE_TEST_CMD_OTHER;
	if ((unsigned int)stage >= RTL_FE_TEST_STAGE_MAX)
		stage = RTL_FE_TEST_STAGE_DEFAULT;
	idx = rtl_fe_test_errno_index(err);
	atomic64_inc(&fe->test.stats[cmd][stage][idx]);
}

enum rtl_fe_test_cmd rtl_fe_test_cmd_enter(struct rtl_fe *fe, int command)
{
	enum rtl_fe_test_cmd cmd;

	switch (command) {
	case FLOW_CLS_REPLACE:
		cmd = RTL_FE_TEST_CMD_REPLACE;
		break;
	case FLOW_CLS_STATS:
		cmd = RTL_FE_TEST_CMD_STATS;
		break;
	case FLOW_CLS_DESTROY:
		cmd = RTL_FE_TEST_CMD_DESTROY;
		break;
	default:
		cmd = RTL_FE_TEST_CMD_OTHER;
		break;
	}
	if (fe && fe->test.initialized)
		atomic64_inc(&fe->test.cmd_calls[cmd]);
	return cmd;
}

void rtl_fe_test_cmd_ok(struct rtl_fe *fe, enum rtl_fe_test_cmd cmd)
{
	if (!fe || !fe->test.initialized)
		return;
	if ((unsigned int)cmd >= RTL_FE_TEST_CMD_MAX)
		cmd = RTL_FE_TEST_CMD_OTHER;
	atomic64_inc(&fe->test.cmd_ok[cmd]);
}

/* --- debugfs failpoint control --- */

static void rtl_fe_test_point_snapshot(struct rtl_fe *fe,
				       enum rtl_fe_test_point point,
				       struct rtl_fe_test_point_state *out)
{
	unsigned long flags;

	memset(out, 0, sizeof(*out));
	if (rtl_fe_test_point_is_global(point)) {
		spin_lock_irqsave(&rtl_fe_test_global_lock, flags);
		*out = rtl_fe_test_global_points[point];
		spin_unlock_irqrestore(&rtl_fe_test_global_lock, flags);
	} else if (fe && fe->test.initialized) {
		spin_lock_irqsave(&fe->test.lock, flags);
		*out = fe->test.points[point];
		spin_unlock_irqrestore(&fe->test.lock, flags);
	}
}

static int rtl_fe_test_failpoints_show(struct seq_file *s, void *unused)
{
	struct rtl_fe *fe = s->private;
	enum rtl_fe_test_point point;

	for (point = 0; point < RTL_FE_TEST_PT_MAX; point++) {
		struct rtl_fe_test_point_state snapshot;

		if (!fe && !rtl_fe_test_point_is_global(point))
			continue;
		rtl_fe_test_point_snapshot(fe, point, &snapshot);
		seq_printf(s,
			   "point=%s scope=%s enabled=%u fail_nth=%u fail_count=%u errno=%d hits=%llu injected=%llu seq=%llu\n",
			   rtl_fe_test_point_meta[point].name,
			   rtl_fe_test_point_is_global(point) ? "probe" : "fe",
			   snapshot.enabled, snapshot.fail_nth,
			   snapshot.fail_count, snapshot.fail_errno,
			   snapshot.hits, snapshot.injected, snapshot.seq);
	}
	return 0;
}

static int rtl_fe_test_failpoints_open(struct inode *inode,
				       struct file *file)
{
	return single_open(file, rtl_fe_test_failpoints_show,
			   inode->i_private);
}

static int rtl_fe_test_find_point(const char *name)
{
	int i;

	for (i = 0; i < RTL_FE_TEST_PT_MAX; i++)
		if (!strcmp(rtl_fe_test_point_meta[i].name, name))
			return i;
	return -ENOENT;
}

static struct rtl_fe_test_point_state *
rtl_fe_test_point_ptr(struct rtl_fe *fe, enum rtl_fe_test_point point,
		      unsigned long *flags)
{
	if (rtl_fe_test_point_is_global(point)) {
		spin_lock_irqsave(&rtl_fe_test_global_lock, *flags);
		return &rtl_fe_test_global_points[point];
	}
	if (!fe || !fe->test.initialized)
		return NULL;
	spin_lock_irqsave(&fe->test.lock, *flags);
	return &fe->test.points[point];
}

static void rtl_fe_test_point_unlock(struct rtl_fe *fe,
				     enum rtl_fe_test_point point,
				     unsigned long flags)
{
	if (rtl_fe_test_point_is_global(point))
		spin_unlock_irqrestore(&rtl_fe_test_global_lock, flags);
	else
		spin_unlock_irqrestore(&fe->test.lock, flags);
}

static int rtl_fe_test_arm_one(struct rtl_fe *fe,
			       enum rtl_fe_test_point point,
			       unsigned int nth, unsigned int fail_count,
			       int fail_errno)
{
	struct rtl_fe_test_point_state *p;
	unsigned long flags;

	if (!nth)
		nth = 1;
	p = rtl_fe_test_point_ptr(fe, point, &flags);
	if (!p)
		return -ENODEV;
	p->enabled = true;
	p->fail_nth = nth;
	p->fail_count = fail_count;
	p->fail_errno = fail_errno;
	p->hits = 0;
	p->injected = 0;
	p->seq = 0;
	rtl_fe_test_point_unlock(fe, point, flags);
	return 0;
}

static int rtl_fe_test_simple_one(struct rtl_fe *fe,
				  enum rtl_fe_test_point point,
				  const char *op)
{
	struct rtl_fe_test_point_state *p;
	unsigned long flags;

	p = rtl_fe_test_point_ptr(fe, point, &flags);
	if (!p)
		return -ENODEV;
	if (!strcmp(op, "disarm")) {
		p->enabled = false;
	} else if (!strcmp(op, "reset")) {
		p->hits = 0;
		p->injected = 0;
		p->seq = 0;
	} else if (!strcmp(op, "clear")) {
		p->enabled = false;
		p->fail_nth = 1;
		p->fail_count = 1;
		p->fail_errno = -EIO;
		p->hits = 0;
		p->injected = 0;
		p->seq = 0;
	}
	rtl_fe_test_point_unlock(fe, point, flags);
	return 0;
}

static bool rtl_fe_test_point_accessible(struct rtl_fe *fe,
					 enum rtl_fe_test_point point)
{
	return rtl_fe_test_point_is_global(point) || fe;
}

static int rtl_fe_test_apply_all(struct rtl_fe *fe, const char *op)
{
	enum rtl_fe_test_point point;
	int ret;

	for (point = 0; point < RTL_FE_TEST_PT_MAX; point++) {
		if (!rtl_fe_test_point_accessible(fe, point))
			continue;
		ret = rtl_fe_test_simple_one(fe, point, op);
		if (ret && ret != -ENODEV)
			return ret;
	}
	return 0;
}

static int rtl_fe_test_parse_errno(const char *token, int *err)
{
	int val, ret;

	ret = kstrtoint(token, 0, &val);
	if (ret)
		return ret;
	if (val > 0)
		val = -val;
	if (!val)
		val = -EIO;
	if (val < -4095)
		return -EINVAL;
	*err = val;
	return 0;
}

static ssize_t rtl_fe_test_failpoints_write(struct file *file,
					    const char __user *ubuf,
					    size_t count, loff_t *ppos)
{
	struct seq_file *s = file->private_data;
	struct rtl_fe *fe = s ? s->private : NULL;
	char buf[256], *line, *cursor, *cmd, *name, *token;
	unsigned int nth, fail_count;
	int point, err, ret;

	if (!count || count >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;
	buf[count] = '\0';
	line = strim(buf);
	cursor = line;
	cmd = rtl_fe_test_next_token(&cursor);
	if (!cmd || !*cmd)
		return -EINVAL;

	if (sysfs_streq(cmd, "arm")) {
		name = rtl_fe_test_next_token(&cursor);
		if (!name || !*name)
			return -EINVAL;
		point = rtl_fe_test_find_point(name);
		if (point < 0)
			return point;
		if (!rtl_fe_test_point_accessible(fe, point))
			return -EINVAL;
		token = rtl_fe_test_next_token(&cursor);
		if (!token || !*token || kstrtouint(token, 0, &nth))
			return -EINVAL;
		token = rtl_fe_test_next_token(&cursor);
		if (!token || !*token || kstrtouint(token, 0, &fail_count))
			return -EINVAL;
		token = rtl_fe_test_next_token(&cursor);
		if (!token || !*token || rtl_fe_test_parse_errno(token, &err))
			return -EINVAL;
		if (rtl_fe_test_next_token(&cursor))
			return -EINVAL;
		ret = rtl_fe_test_arm_one(fe, point, nth, fail_count, err);
		return ret ? ret : count;
	}

	if (sysfs_streq(cmd, "disarm") || sysfs_streq(cmd, "reset") ||
	    sysfs_streq(cmd, "clear")) {
		name = rtl_fe_test_next_token(&cursor);
		if (name && rtl_fe_test_next_token(&cursor))
			return -EINVAL;
		if (!name || !*name || sysfs_streq(name, "all")) {
			ret = rtl_fe_test_apply_all(fe, cmd);
			return ret ? ret : count;
		}
		point = rtl_fe_test_find_point(name);
		if (point < 0)
			return point;
		if (!rtl_fe_test_point_accessible(fe, point))
			return -EINVAL;
		ret = rtl_fe_test_simple_one(fe, point, cmd);
		return ret ? ret : count;
	}

	return -EINVAL;
}

static const struct file_operations rtl_fe_test_failpoints_fops = {
	.owner = THIS_MODULE,
	.open = rtl_fe_test_failpoints_open,
	.read = seq_read,
	.write = rtl_fe_test_failpoints_write,
	.llseek = seq_lseek,
	.release = single_release,
};

/* --- debugfs error classification --- */

static int rtl_fe_test_errors_show(struct seq_file *s, void *unused)
{
	struct rtl_fe *fe = s->private;
	enum rtl_fe_test_cmd cmd;
	enum rtl_fe_test_stage stage;
	enum rtl_fe_test_err err;

	if (!fe || !fe->test.initialized)
		return -ENODEV;

	for (cmd = 0; cmd < RTL_FE_TEST_CMD_MAX; cmd++)
		seq_printf(s, "cmd=%s calls=%llu ok=%llu\n",
			   rtl_fe_test_cmd_names[cmd],
			   (u64)atomic64_read(&fe->test.cmd_calls[cmd]),
			   (u64)atomic64_read(&fe->test.cmd_ok[cmd]));

	for (cmd = 0; cmd < RTL_FE_TEST_CMD_MAX; cmd++) {
		for (stage = 0; stage < RTL_FE_TEST_STAGE_MAX; stage++) {
			for (err = 0; err < RTL_FE_TEST_ERR_MAX; err++) {
				u64 value = atomic64_read(
					&fe->test.stats[cmd][stage][err]);

				if (!value)
					continue;
				seq_printf(s,
					   "cmd=%s class=%s stage=%s errno=%s count=%llu\n",
					   rtl_fe_test_cmd_names[cmd],
					   rtl_fe_test_stage_class(stage),
					   rtl_fe_test_stage_names[stage],
					   rtl_fe_test_err_names[err],
					   value);
			}
		}
	}
	return 0;
}

static int rtl_fe_test_errors_open(struct inode *inode, struct file *file)
{
	return single_open(file, rtl_fe_test_errors_show, inode->i_private);
}

static ssize_t rtl_fe_test_errors_write(struct file *file,
					const char __user *ubuf,
					size_t count, loff_t *ppos)
{
	struct seq_file *s = file->private_data;
	struct rtl_fe *fe = s ? s->private : NULL;
	char buf[32], *line;
	enum rtl_fe_test_cmd cmd;
	enum rtl_fe_test_stage stage;
	enum rtl_fe_test_err err;

	if (!fe || !fe->test.initialized)
		return -ENODEV;
	if (!count || count >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;
	buf[count] = '\0';
	line = strim(buf);
	if (!sysfs_streq(line, "reset"))
		return -EINVAL;
	for (cmd = 0; cmd < RTL_FE_TEST_CMD_MAX; cmd++) {
		atomic64_set(&fe->test.cmd_calls[cmd], 0);
		atomic64_set(&fe->test.cmd_ok[cmd], 0);
		for (stage = 0; stage < RTL_FE_TEST_STAGE_MAX; stage++)
			for (err = 0; err < RTL_FE_TEST_ERR_MAX; err++)
				atomic64_set(&fe->test.stats[cmd][stage][err], 0);
	}
	return count;
}

static const struct file_operations rtl_fe_test_errors_fops = {
	.owner = THIS_MODULE,
	.open = rtl_fe_test_errors_open,
	.read = seq_read,
	.write = rtl_fe_test_errors_write,
	.llseek = seq_lseek,
	.release = single_release,
};

/* --- per-flow install EEXIST diagnostics --- */

static const char * const
rtl_fe_test_eexist_source_names[RTL_FE_TEST_EEXIST_SRC_MAX] = {
	[RTL_FE_TEST_EEXIST_COOKIE] = "cookie",
	[RTL_FE_TEST_EEXIST_HASH_CRC] = "hash_crc",
	[RTL_FE_TEST_EEXIST_RHASHTABLE] = "rhashtable",
};

void rtl_fe_test_eexist(struct rtl_fe *fe, const struct rtl_fe_rule *data,
			const struct rtl_fe_flow *existing,
			unsigned long cookie, unsigned int hash_index,
			u32 crc32, u16 crc16,
			enum rtl_fe_test_eexist_source source, int err)
{
	unsigned long flags;
	struct rtl_fe_test_eexist_entry *entry;
	u32 idx;
	u64 seq;

	if (!fe || !fe->test.initialized || err != -EEXIST)
		return;
	if ((unsigned int)source >= RTL_FE_TEST_EEXIST_SRC_MAX)
		source = RTL_FE_TEST_EEXIST_RHASHTABLE;

	spin_lock_irqsave(&fe->test.lock, flags);
	idx = fe->test.eexist_head;
	entry = &fe->test.eexists[idx];
	memset(entry, 0, sizeof(*entry));
	seq = ++fe->test.eexist_seq;
	entry->seq = seq;
	entry->cookie = cookie;
	entry->jiffies = jiffies;
	entry->crc32 = crc32;
	entry->crc16 = crc16;
	entry->hash_index = hash_index;
	entry->source_type = (u8)source;
	entry->err = err;
	if (existing) {
		entry->existing_cookie = existing->cookie;
		entry->existing_owner_cookie = existing->owner_cookie;
		entry->existing_gen = existing->gen;
		entry->existing_jiffies = existing->created_jiffies;
		entry->existing_age_jiffies =
			jiffies - existing->created_jiffies;
		entry->existing_deleting = existing->deleting;
		entry->existing_hashed = existing->hashed;
		if (existing->input)
			entry->existing_input_source = existing->input->source;
		if (existing->output)
			entry->existing_output_source = existing->output->source;
		if (existing->binding)
			entry->existing_binding_id = existing->binding->test_id;
	}
	if (data) {
		entry->kind = (u8)data->kind;
		entry->proto = data->key.protocol;
		entry->sport = data->key.source_port;
		entry->dport = data->key.destination_port;
		entry->llid = data->key.llid;
		entry->ingress = data->key.ingress;
		entry->profile = data->key.profile;
		entry->mask = data->key.mask;
		memcpy(entry->source, data->key.source, sizeof(entry->source));
		memcpy(entry->destination, data->key.destination,
		       sizeof(entry->destination));
		if (data->input)
			entry->request_input_source = data->input->source;
		if (data->output)
			entry->request_output_source = data->output->source;
		if (data->binding)
			entry->request_binding_id = data->binding->test_id;
	}
	fe->test.eexist_head = (idx + 1) % RTL_FE_TEST_EEXIST_RING;
	if (fe->test.eexist_count < RTL_FE_TEST_EEXIST_RING)
		fe->test.eexist_count++;
	spin_unlock_irqrestore(&fe->test.lock, flags);

	pr_notice("rtl9617c-fe-test: eexist seq=%llu source=%s cookie=0x%lx crc32=0x%08x index=%u errno=%d\n",
		  seq, rtl_fe_test_eexist_source_names[source], cookie, crc32,
		  hash_index, err);
}

static int rtl_fe_test_eexist_show(struct seq_file *s, void *unused)
{
	struct rtl_fe *fe = s->private;
	u32 head, count, start, i;

	if (!fe || !fe->test.initialized)
		return -ENODEV;

	spin_lock_irq(&fe->test.lock);
	count = fe->test.eexist_count;
	if (count > RTL_FE_TEST_EEXIST_RING)
		count = RTL_FE_TEST_EEXIST_RING;
	head = fe->test.eexist_head;
	spin_unlock_irq(&fe->test.lock);
	start = (head + RTL_FE_TEST_EEXIST_RING - count) % RTL_FE_TEST_EEXIST_RING;
	for (i = 0; i < count; i++) {
		struct rtl_fe_test_eexist_entry e;
		u32 idx = (start + i) % RTL_FE_TEST_EEXIST_RING;
		const char *source_name;

		spin_lock_irq(&fe->test.lock);
		e = fe->test.eexists[idx];
		spin_unlock_irq(&fe->test.lock);
		source_name = e.source_type < RTL_FE_TEST_EEXIST_SRC_MAX ?
			      rtl_fe_test_eexist_source_names[e.source_type] :
			      "unknown";
		seq_printf(s,
			   "seq=%llu source=%s cookie=0x%016llx jiffies=%llu kind=%u proto=%u sport=%u dport=%u src=%08x:%08x:%08x:%08x dst=%08x:%08x:%08x:%08x index=%u crc32=0x%08x crc16=0x%04x llid=%u ingress=%u profile=%u mask=%u errno=%d existing_cookie=0x%016llx existing_owner_cookie=0x%016llx existing_gen=%llu existing_jiffies=%llu existing_age=%llu existing_input=%u existing_output=%u existing_binding_id=%llu existing_deleting=%u existing_hashed=%u request_input=%u request_output=%u request_binding_id=%llu\n",
			   e.seq, source_name, e.cookie, e.jiffies, e.kind,
			   e.proto, e.sport, e.dport, e.source[0], e.source[1],
			   e.source[2], e.source[3], e.destination[0],
			   e.destination[1], e.destination[2],
			   e.destination[3], e.hash_index, e.crc32, e.crc16,
			   e.llid, e.ingress, e.profile, e.mask, e.err,
			   e.existing_cookie, e.existing_owner_cookie,
			   e.existing_gen, e.existing_jiffies,
			   e.existing_age_jiffies, e.existing_input_source,
			   e.existing_output_source, e.existing_binding_id,
			   e.existing_deleting, e.existing_hashed,
			   e.request_input_source, e.request_output_source,
			   e.request_binding_id);
	}
	return 0;
}

static int rtl_fe_test_eexist_open(struct inode *inode, struct file *file)
{
	return single_open(file, rtl_fe_test_eexist_show, inode->i_private);
}

static ssize_t rtl_fe_test_eexist_write(struct file *file,
					const char __user *ubuf,
					size_t count, loff_t *ppos)
{
	struct seq_file *s = file->private_data;
	struct rtl_fe *fe = s ? s->private : NULL;
	char buf[32], *line;
	unsigned long flags;

	if (!fe || !fe->test.initialized)
		return -ENODEV;
	if (!count || count >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;
	buf[count] = '\0';
	line = strim(buf);
	if (!sysfs_streq(line, "reset"))
		return -EINVAL;
	spin_lock_irqsave(&fe->test.lock, flags);
	fe->test.eexist_head = 0;
	fe->test.eexist_count = 0;
	fe->test.eexist_seq = 0;
	memset(fe->test.eexists, 0, sizeof(fe->test.eexists));
	spin_unlock_irqrestore(&fe->test.lock, flags);
	return count;
}

static const struct file_operations rtl_fe_test_eexist_fops = {
	.owner = THIS_MODULE,
	.open = rtl_fe_test_eexist_open,
	.read = seq_read,
	.write = rtl_fe_test_eexist_write,
	.llseek = seq_lseek,
	.release = single_release,
};

/* --- binding and destroy lifecycle summaries --- */

void rtl_fe_test_binding_init(struct rtl_fe *fe,
			      struct rtl_fe_binding *binding)
{
	if (!fe || !binding || !fe->test.initialized)
		return;
	binding->test_id = atomic64_inc_return(&fe->test.binding_seq);
	binding->created_jiffies = jiffies;
}

void rtl_fe_test_binding_flush(struct rtl_fe *fe, struct rtl_fe_port *port,
			       struct rtl_fe_binding *binding,
			       unsigned int deleted, int ret)
{
	unsigned long flags;

	if (!fe || !fe->test.initialized)
		return;
	atomic64_inc(&fe->test.binding_flush_calls);
	atomic64_add(deleted, &fe->test.binding_flush_deleted);
	if (ret)
		atomic64_inc(&fe->test.binding_flush_fail);
	spin_lock_irqsave(&fe->test.lock, flags);
	fe->test.binding_flush_last_jiffies = jiffies;
	fe->test.binding_flush_last_port = port ? port->source : 0;
	fe->test.binding_flush_last_binding_id = binding ? binding->test_id : 0;
	fe->test.binding_flush_last_deleted = deleted;
	fe->test.binding_flush_last_ret = ret;
	spin_unlock_irqrestore(&fe->test.lock, flags);
}

void rtl_fe_test_block_release(struct rtl_fe *fe, struct rtl_fe_port *port,
			       struct rtl_fe_binding *binding, int ret)
{
	unsigned long flags;

	if (!fe || !fe->test.initialized)
		return;
	atomic64_inc(&fe->test.binding_release_calls);
	if (ret)
		atomic64_inc(&fe->test.binding_release_fail);
	spin_lock_irqsave(&fe->test.lock, flags);
	fe->test.binding_release_last_jiffies = jiffies;
	fe->test.binding_release_last_port = port ? port->source : 0;
	fe->test.binding_release_last_binding_id =
		binding ? binding->test_id : 0;
	fe->test.binding_release_last_ret = ret;
	spin_unlock_irqrestore(&fe->test.lock, flags);
}

void rtl_fe_test_destroy_skip(struct rtl_fe *fe, bool found)
{
	if (!fe || !fe->test.initialized)
		return;
	if (found)
		atomic64_inc(&fe->test.destroy_skip_found_other_owner);
	else
		atomic64_inc(&fe->test.destroy_skip_not_found);
}

static int rtl_fe_test_lifecycle_show(struct seq_file *s, void *unused)
{
	struct rtl_fe *fe = s->private;
	unsigned long flags;
	u64 flush_jiffies, release_jiffies;
	u64 flush_binding_id, release_binding_id;
	u32 flush_port, release_port, flush_deleted;
	int flush_ret, release_ret;
	int i;

	if (!fe || !fe->test.initialized)
		return -ENODEV;

	spin_lock_irqsave(&fe->test.lock, flags);
	flush_jiffies = fe->test.binding_flush_last_jiffies;
	release_jiffies = fe->test.binding_release_last_jiffies;
	flush_binding_id = fe->test.binding_flush_last_binding_id;
	release_binding_id = fe->test.binding_release_last_binding_id;
	flush_port = fe->test.binding_flush_last_port;
	release_port = fe->test.binding_release_last_port;
	flush_deleted = fe->test.binding_flush_last_deleted;
	flush_ret = fe->test.binding_flush_last_ret;
	release_ret = fe->test.binding_release_last_ret;
	spin_unlock_irqrestore(&fe->test.lock, flags);

	seq_printf(s,
		   "binding_seq=%lld binding_flush_calls=%lld binding_flush_fail=%lld binding_flush_deleted=%lld binding_flush_last_jiffies=%llu binding_flush_last_port=%u binding_flush_last_binding_id=%llu binding_flush_last_deleted=%u binding_flush_last_ret=%d binding_release_calls=%lld binding_release_fail=%lld binding_release_last_jiffies=%llu binding_release_last_port=%u binding_release_last_binding_id=%llu binding_release_last_ret=%d destroy_skip_found_other_owner=%lld destroy_skip_not_found=%lld\n",
		   (long long)atomic64_read(&fe->test.binding_seq),
		   (long long)atomic64_read(&fe->test.binding_flush_calls),
		   (long long)atomic64_read(&fe->test.binding_flush_fail),
		   (long long)atomic64_read(&fe->test.binding_flush_deleted),
		   flush_jiffies, flush_port, flush_binding_id, flush_deleted,
		   flush_ret,
		   (long long)atomic64_read(&fe->test.binding_release_calls),
		   (long long)atomic64_read(&fe->test.binding_release_fail),
		   release_jiffies, release_port, release_binding_id,
		   release_ret,
		   (long long)atomic64_read(
			   &fe->test.destroy_skip_found_other_owner),
		   (long long)atomic64_read(
			   &fe->test.destroy_skip_not_found));
	seq_printf(s, "parse_eop_total=%lld parse_eop_kind=[%lld,%lld,%lld] parse_eop_ip=[%lld,%lld,%lld,%lld,%lld]\n",
		   (long long)atomic64_read(&fe->test.parse_eop_total),
		   (long long)atomic64_read(&fe->test.parse_eop_kind[0]),
		   (long long)atomic64_read(&fe->test.parse_eop_kind[1]),
		   (long long)atomic64_read(&fe->test.parse_eop_kind[2]),
		   (long long)atomic64_read(&fe->test.parse_eop_ip[0]),
		   (long long)atomic64_read(&fe->test.parse_eop_ip[1]),
		   (long long)atomic64_read(&fe->test.parse_eop_ip[2]),
		   (long long)atomic64_read(&fe->test.parse_eop_ip[3]),
		   (long long)atomic64_read(&fe->test.parse_eop_ip[4]));
	for (i = 0; i < RTL_FE_TEST_PARSE_LINE_COUNT; i++) {
		s64 v = atomic64_read(&fe->test.parse_eop_line[i]);

		if (v)
			seq_printf(s, "parse_eop_line[%u]=%lld\n",
				   RTL_FE_TEST_PARSE_LINE_BASE + i,
				   (long long)v);
	}
	return 0;
}

static int rtl_fe_test_lifecycle_open(struct inode *inode,
				      struct file *file)
{
	return single_open(file, rtl_fe_test_lifecycle_show,
			   inode->i_private);
}

static const struct file_operations rtl_fe_test_lifecycle_fops = {
	.owner = THIS_MODULE,
	.open = rtl_fe_test_lifecycle_open,
	.read = seq_read,
	.llseek = seq_lseek,
	.release = single_release,
};

/* --- FIX-01 lifecycle progress markers --- */

void rtl_fe_test_mark(struct rtl_fe *fe, const char *fmt, ...)
{
	unsigned long flags;
	char msg[RTL_FE_TEST_MARK_LEN];
	struct rtl_fe_test_mark_entry *entry;
	va_list args;
	u32 idx;
	u64 seq;

	if (!fe || !fe->test.initialized)
		return;
	va_start(args, fmt);
	vscnprintf(msg, sizeof(msg), fmt, args);
	va_end(args);

	spin_lock_irqsave(&fe->test.lock, flags);
	idx = fe->test.mark_head;
	entry = &fe->test.marks[idx];
	seq = ++fe->test.mark_seq;
	entry->seq = seq;
	entry->ts_ns = ktime_get_ns();
	strscpy(entry->msg, msg, sizeof(entry->msg));
	fe->test.mark_head = (idx + 1) % RTL_FE_TEST_MARK_RING;
	if (fe->test.mark_count < RTL_FE_TEST_MARK_RING)
		fe->test.mark_count++;
	spin_unlock_irqrestore(&fe->test.lock, flags);

	pr_notice("rtl9617c-fe-test: mark=%llu %s\n", seq, msg);
}

static int rtl_fe_test_marks_show(struct seq_file *s, void *unused)
{
	struct rtl_fe *fe = s->private;
	u32 head, count, start, i;

	if (!fe || !fe->test.initialized)
		return -ENODEV;

	spin_lock_irq(&fe->test.lock);
	count = fe->test.mark_count;
	if (count > RTL_FE_TEST_MARK_RING)
		count = RTL_FE_TEST_MARK_RING;
	head = fe->test.mark_head;
	spin_unlock_irq(&fe->test.lock);
	start = (head + RTL_FE_TEST_MARK_RING - count) % RTL_FE_TEST_MARK_RING;
	for (i = 0; i < count; i++) {
		struct rtl_fe_test_mark_entry e;
		u32 idx = (start + i) % RTL_FE_TEST_MARK_RING;

		spin_lock_irq(&fe->test.lock);
		e = fe->test.marks[idx];
		spin_unlock_irq(&fe->test.lock);
		seq_printf(s, "seq=%llu ts_ns=%llu msg=%s\n",
			   e.seq, e.ts_ns, e.msg);
	}
	return 0;
}

static int rtl_fe_test_marks_open(struct inode *inode, struct file *file)
{
	return single_open(file, rtl_fe_test_marks_show, inode->i_private);
}

static ssize_t rtl_fe_test_marks_write(struct file *file,
				       const char __user *ubuf,
				       size_t count, loff_t *ppos)
{
	struct seq_file *s = file->private_data;
	struct rtl_fe *fe = s ? s->private : NULL;
	char buf[32], *line;
	unsigned long flags;

	if (!fe || !fe->test.initialized)
		return -ENODEV;
	if (!count || count >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;
	buf[count] = '\0';
	line = strim(buf);
	if (!sysfs_streq(line, "reset"))
		return -EINVAL;
	spin_lock_irqsave(&fe->test.lock, flags);
	fe->test.mark_head = 0;
	fe->test.mark_count = 0;
	fe->test.mark_seq = 0;
	memset(fe->test.marks, 0, sizeof(fe->test.marks));
	spin_unlock_irqrestore(&fe->test.lock, flags);
	return count;
}

static const struct file_operations rtl_fe_test_marks_fops = {
	.owner = THIS_MODULE,
	.open = rtl_fe_test_marks_open,
	.read = seq_read,
	.write = rtl_fe_test_marks_write,
	.llseek = seq_lseek,
	.release = single_release,
};

/* --- synthetic tunnel / FE lifecycle commands --- */

static void rtl_fe_test_record(struct rtl_fe *fe, int tunnel_index,
			       const char *cmd, int ret)
{
	unsigned long flags;
	char msg[sizeof(fe->test.last)];

	if (!fe || !fe->test.initialized)
		return;
	if (ret)
		scnprintf(msg, sizeof(msg), "cmd=%s ret=%d", cmd, ret);
	else
		scnprintf(msg, sizeof(msg), "cmd=%s ok", cmd);
	spin_lock_irqsave(&fe->test.lock, flags);
	if (tunnel_index >= 0)
		fe->test.last_tunnel_index = tunnel_index;
	memcpy(fe->test.last, msg, sizeof(fe->test.last));
	spin_unlock_irqrestore(&fe->test.lock, flags);
}

static int rtl_fe_test_cmd_show(struct seq_file *s, void *unused)
{
	struct rtl_fe *fe = s->private;
	struct rtl_fe_flow *flow;
	unsigned int flows = 0, retries = 0;
	unsigned long flags;
	char last[sizeof(fe->test.last)];
	int last_tunnel_index;

	if (!fe || !fe->test.initialized)
		return -ENODEV;

	mutex_lock(&fe->lock);
	list_for_each_entry(flow, &fe->flows, list)
		flows++;
	list_for_each_entry(flow, &fe->retries, retry)
		retries++;
	seq_printf(s,
		   "enabled=%u prepared=%u error=%d flows=%u retries=%u tunnel_pending=%u\n",
		   fe->enabled, fe->prepared, fe->error, flows, retries,
		   rtl_fe_tunnel_has_pending(fe));
	mutex_unlock(&fe->lock);

	spin_lock_irqsave(&fe->test.lock, flags);
	memcpy(last, fe->test.last, sizeof(last));
	last[sizeof(last) - 1] = '\0';
	last_tunnel_index = fe->test.last_tunnel_index;
	spin_unlock_irqrestore(&fe->test.lock, flags);
	seq_printf(s, "last_tunnel_index=%d last=%s\n",
		   last_tunnel_index, last);
	return 0;
}

static int rtl_fe_test_cmd_open(struct inode *inode, struct file *file)
{
	return single_open(file, rtl_fe_test_cmd_show, inode->i_private);
}

static int rtl_fe_test_tunnel_type(const char *name,
				   struct rtl_fe_tunnel_key *key)
{
	u32 nonce = atomic_inc_return(&rtl_fe_test_nonce);
	unsigned int i;

	memset(key, 0, sizeof(*key));
	key->sport = 49152 + (nonce & 0x3ff);
	key->dport = 4789;
	key->vni = 0x12340000 | (nonce & 0xffff);
	key->ppp_len = 4;
	key->tid = 0x1000 | (nonce & 0xff);
	key->sid = 0x2000 | (nonce & 0xff);
	key->peer_tid = 0x3000 | (nonce & 0xff);
	key->peer_sid = 0x4000 | (nonce & 0xff);
	key->param_hash = nonce;
	key->outer_smac[0] = 0x02;
	key->outer_smac[5] = 0x01;
	key->outer_dmac[0] = 0x02;
	key->outer_dmac[5] = 0x02;
	for (i = 0; i < sizeof(key->src); i++) {
		key->src[i] = 0x20 + ((i + nonce) & 0x3f);
		key->dst[i] = 0x40 + ((i + (nonce >> 8)) & 0x3f);
	}

	if (sysfs_streq(name, "dslite")) {
		key->type = RTL_FE_DUAL_TYPE_IP4INIP6;
		key->af = AF_INET;
	} else if (sysfs_streq(name, "6rd")) {
		key->type = RTL_FE_DUAL_TYPE_6RD;
		key->af = AF_INET;
	} else if (sysfs_streq(name, "mapt")) {
		key->type = RTL_FE_DUAL_TYPE_MAPT;
		key->af = AF_INET;
	} else if (sysfs_streq(name, "l2tp")) {
		key->type = RTL_FE_DUAL_TYPE_L2TP;
		key->af = AF_INET;
	} else if (sysfs_streq(name, "pptp")) {
		key->type = RTL_FE_DUAL_TYPE_PPTP;
		key->af = AF_INET;
	} else if (sysfs_streq(name, "vxlan")) {
		key->type = RTL_FE_DUAL_TYPE_VXLAN;
		key->af = AF_INET;
	} else if (sysfs_streq(name, "vxlan6")) {
		key->type = RTL_FE_DUAL_TYPE_VXLAN;
		key->af = AF_INET6;
	} else {
		return -EINVAL;
	}
	return 0;
}

static ssize_t rtl_fe_test_cmd_write(struct file *file,
				     const char __user *ubuf,
				     size_t count, loff_t *ppos)
{
	struct seq_file *s = file->private_data;
	struct rtl_fe *fe = s ? s->private : NULL;
	struct rtl_fe_tunnel_key key;
	struct rtl_fe_tunnel_binding binding;
	char buf[256], *line, *cursor, *cmd, *type_name, *token;
	unsigned int index;
	bool decap = false;
	int ret;

	if (!fe || !fe->test.initialized)
		return -ENODEV;
	if (!count || count >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, count))
		return -EFAULT;
	buf[count] = '\0';
	line = strim(buf);
	if (!*line)
		return -EINVAL;

	cursor = line;
	cmd = rtl_fe_test_next_token(&cursor);
	if (!cmd || !*cmd)
		return -EINVAL;

	if (sysfs_streq(cmd, "tunnel-get")) {
		type_name = rtl_fe_test_next_token(&cursor);
		token = NULL;
		if (!type_name || !*type_name) {
			type_name = "vxlan6";
		} else if (sysfs_streq(type_name, "decap")) {
			decap = true;
			type_name = "vxlan6";
		} else {
			token = rtl_fe_test_next_token(&cursor);
			if (token && *token) {
				if (!sysfs_streq(token, "decap"))
					return -EINVAL;
				decap = true;
			}
		}
		if (rtl_fe_test_next_token(&cursor))
			return -EINVAL;
		ret = rtl_fe_test_tunnel_type(type_name, &key);
		if (ret)
			return ret;
		key.decap = decap;
		if (decap) {
			key.cls_profile = 0;
			key.param_hash = 0;
		}
		memset(&binding, 0, sizeof(binding));
		mutex_lock(&fe->lock);
		ret = rtl_fe_tunnel_flow_get(fe, &key, 0, &binding);
		mutex_unlock(&fe->lock);
		if (!ret)
			rtl_fe_test_record(fe, binding.dual_index, "tunnel-get",
					   0);
		else
			rtl_fe_test_record(fe, -1, "tunnel-get", ret);
		return ret ? ret : count;
	}

	if (sysfs_streq(cmd, "tunnel-put")) {
		token = rtl_fe_test_next_token(&cursor);
		if (!token || !*token || kstrtouint(token, 0, &index) ||
		    rtl_fe_test_next_token(&cursor))
			return -EINVAL;
		if (index >= RTL_FE_DUAL_CONTROL_ENTRIES)
			return -EINVAL;
		mutex_lock(&fe->lock);
		ret = rtl_fe_tunnel_flow_put(fe, index);
		mutex_unlock(&fe->lock);
		rtl_fe_test_record(fe, ret ? -1 : (int)index, "tunnel-put",
				   ret);
		return ret ? ret : count;
	}

	if (sysfs_streq(cmd, "tunnel-cleanup")) {
		if (rtl_fe_test_next_token(&cursor))
			return -EINVAL;
		mutex_lock(&fe->lock);
		ret = rtl_fe_tunnel_cleanup_pending(fe);
		mutex_unlock(&fe->lock);
		rtl_fe_test_record(fe, -1, "tunnel-cleanup", ret);
		return ret ? ret : count;
	}

	if (sysfs_streq(cmd, "cleanup-now")) {
		if (rtl_fe_test_next_token(&cursor))
			return -EINVAL;
		mod_delayed_work(system_wq, &fe->cleanup_work, 0);
		rtl_fe_test_record(fe, -1, "cleanup-now", 0);
		return count;
	}

	if (sysfs_streq(cmd, "fe-disable")) {
		if (rtl_fe_test_next_token(&cursor))
			return -EINVAL;
		ret = rtl_fe_test_disable(fe);
		rtl_fe_test_record(fe, -1, "fe-disable", ret);
		return ret ? ret : count;
	}

	if (sysfs_streq(cmd, "fe-enable")) {
		if (rtl_fe_test_next_token(&cursor))
			return -EINVAL;
		ret = rtl_fe_test_enable(fe);
		rtl_fe_test_record(fe, -1, "fe-enable", ret);
		return ret ? ret : count;
	}

	return -EINVAL;
}

static const struct file_operations rtl_fe_test_cmd_fops = {
	.owner = THIS_MODULE,
	.open = rtl_fe_test_cmd_open,
	.read = seq_read,
	.write = rtl_fe_test_cmd_write,
	.llseek = seq_lseek,
	.release = single_release,
};

void rtl_fe_test_debugfs_init(struct rtl_fe *fe)
{
	if (!fe || !fe->test.initialized || !fe->debugfs ||
	    IS_ERR_OR_NULL(fe->debugfs))
		return;
	debugfs_create_file("failpoints", 0600, fe->debugfs, fe,
			    &rtl_fe_test_failpoints_fops);
	debugfs_create_file("errors", 0600, fe->debugfs, fe,
			    &rtl_fe_test_errors_fops);
	debugfs_create_file("eexist", 0600, fe->debugfs, fe,
			    &rtl_fe_test_eexist_fops);
	debugfs_create_file("lifecycle", 0400, fe->debugfs, fe,
			    &rtl_fe_test_lifecycle_fops);
	debugfs_create_file("marks", 0600, fe->debugfs, fe,
			    &rtl_fe_test_marks_fops);
	debugfs_create_file("test", 0600, fe->debugfs, fe,
			    &rtl_fe_test_cmd_fops);
}

void rtl_fe_test_global_init(void)
{
	struct dentry *dir;

	if (rtl_fe_test_global_dir)
		return;
	dir = debugfs_create_dir("rtl9617c-test", NULL);
	if (IS_ERR_OR_NULL(dir)) {
		pr_warn("rtl9617c-test: failed to create global debugfs dir\n");
		return;
	}
	rtl_fe_test_global_dir = dir;
	debugfs_create_file("failpoints", 0600, dir, NULL,
			    &rtl_fe_test_failpoints_fops);
}

void rtl_fe_test_global_exit(void)
{
	debugfs_remove_recursive(rtl_fe_test_global_dir);
	rtl_fe_test_global_dir = NULL;
}
