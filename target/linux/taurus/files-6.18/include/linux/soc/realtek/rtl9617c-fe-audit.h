/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef _LINUX_SOC_REALTEK_RTL9617C_FE_AUDIT_H
#define _LINUX_SOC_REALTEK_RTL9617C_FE_AUDIT_H

#include <linux/types.h>

/*
 * Shared conntrack-extension state for L3FE POL2 audit binding.
 *
 * The DPI module resolves an audit group once, stores it here before setting
 * DPI_MARK_DONE, and then releases its private flow record immediately.  L3FE
 * reads the extension directly when the flowtable installs (or re-installs)
 * the hardware rule.  No DPI lookup callback is used on the FE install path.
 *
 * state:
 *   0x00        unclassified / no audit decision
 *   0x01..0x1f  resolved POL2 audit group
 *   0xff        blocked; FE must not bind a POL2 group
 *
 * Groups 1..31 map onto the 64-slot L3TE POL2 table as:
 *   Uplink   (LAN -> WAN): POL2 slot = grp      (1..31)
 *   Downlink (WAN -> LAN): POL2 slot = 32 + grp (33..63)
 */
#define RTL_FE_AUDIT_MAX_GROUPS		32U
#define RTL_FE_AUDIT_GRP_OTHER		31U
#define RTL9617C_CT_AUDIT_GRP_MAX	31U
#define RTL9617C_CT_AUDIT_STATE_NONE	0x00U
#define RTL9617C_CT_AUDIT_STATE_BLOCKED	0xffU

struct rtl9617c_ct_audit {
	u8 state;
};

/*
 * Policy latch owned/defined/exported by built-in L3FE and written by the
 * loadable DPI module.
 * ACTIVE=0 (module absent/unloaded): FE keeps the legacy no-hook behavior and
 * falls back to OTHER.  ACTIVE=1 && ENABLED=0: FE skips POL2 binding, matching
 * the old callback returning -1 when audit is disabled.
 */
#define RTL9617C_FE_AUDIT_POLICY_ACTIVE		0x01U
#define RTL9617C_FE_AUDIT_POLICY_ENABLED	0x02U
extern u8 rtl9617c_fe_audit_policy;

#endif /* _LINUX_SOC_REALTEK_RTL9617C_FE_AUDIT_H */
