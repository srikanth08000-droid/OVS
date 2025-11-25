/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2024 [Your Name/Organization]
 *
 * OVS Datapath for FreeBSD
 * 
 * This is the main datapath module that implements Open vSwitch kernel
 * datapath for FreeBSD using the netlink interface.
 * 
 * Architecture:
 *   - Registers 3 genetlink families (datapath, vport, flow)
 *   - Handles netlink commands from userspace (ovs-vswitchd)
 *   - Manages datapaths, virtual ports, and flow tables
 *   - Processes packets according to OpenFlow rules
 */

#include <sys/param.h>
#include <sys/types.h>
#include <sys/errno.h>
#include <sys/module.h>
#include <sys/kernel.h>
#include <sys/systm.h>
#include <sys/malloc.h>
#include <sys/mbuf.h>
#include <sys/socket.h>
#include <sys/lock.h>
#include <sys/mutex.h>

#include <net/if.h>
#include <net/if_var.h>
#include <net/if_types.h>
#include <net/if_clone.h>
#include <net/if_media.h>
#include <net/ethernet.h>
/* #include <net/bpf.h> */  /* Not using BPF yet */
#include <sys/sockio.h>

#include <netlink/netlink.h>
#include <netlink/netlink_ctl.h>
#include <netlink/netlink_generic.h>

/*
 * OVS Protocol Family Names (must match userspace)
 * From: include/openvswitch/datapath-protocol.h
 */
#define OVS_DATAPATH_FAMILY  "ovs_datapath"
#define OVS_VPORT_FAMILY     "ovs_vport"
#define OVS_FLOW_FAMILY      "ovs_flow"
#define OVS_PACKET_FAMILY    "ovs_packet"

#define OVS_DATAPATH_VERSION 2
#define OVS_VPORT_VERSION    2
#define OVS_FLOW_VERSION     1
#define OVS_PACKET_VERSION   1

/*
 * OVS Netlink Header
 * This header appears after the generic netlink header in all OVS messages
 */
struct ovs_header {
	int dp_ifindex;		/* Datapath ifindex */
};

/*
 * OVS Netlink Commands and Attributes
 * From: include/uapi/linux/openvswitch.h
 */

/* Datapath commands */
enum ovs_datapath_cmd {
	OVS_DP_CMD_UNSPEC,
	OVS_DP_CMD_NEW,		/* Create new datapath */
	OVS_DP_CMD_DEL,		/* Delete datapath */
	OVS_DP_CMD_GET,		/* Get datapath info */
	OVS_DP_CMD_SET		/* Modify datapath */
};

/* Datapath attributes */
enum ovs_datapath_attr {
	OVS_DP_ATTR_UNSPEC,
	OVS_DP_ATTR_NAME,		/* Datapath name (string) */
	OVS_DP_ATTR_UPCALL_PID,		/* Netlink PID for upcalls (uint32) */
	OVS_DP_ATTR_STATS,		/* struct ovs_dp_stats */
	OVS_DP_ATTR_MEGAFLOW_STATS,	/* struct ovs_dp_megaflow_stats */
	OVS_DP_ATTR_USER_FEATURES,	/* uint32 feature flags */
	OVS_DP_ATTR_PAD,
	OVS_DP_ATTR_MASKS_CACHE_SIZE,
	OVS_DP_ATTR_PER_CPU_PIDS,
	OVS_DP_ATTR_IFINDEX,		/* Datapath ifindex (int32) */
	__OVS_DP_ATTR_MAX
};
#define OVS_DP_ATTR_MAX (__OVS_DP_ATTR_MAX - 1)

/* Datapath statistics */
struct ovs_dp_stats {
	uint64_t n_hit;		/* Number of flow table matches */
	uint64_t n_missed;	/* Number of flow table misses */
	uint64_t n_lost;	/* Number of misses not sent to userspace */
	uint64_t n_flows;	/* Number of flows present */
};

/* Datapath feature flags */
#define OVS_DP_F_UNALIGNED		(1 << 0)  /* Allow unaligned netlink attrs */
#define OVS_DP_F_VPORT_PIDS		(1 << 1)  /* Multiple PIDs per vport */
#define OVS_DP_F_TC_RECIRC_SHARING	(1 << 2)  /* TC offload recirc sharing */
#define OVS_DP_F_DISPATCH_UPCALL_PER_CPU (1 << 3)  /* Per-CPU upcall dispatch */

/* Vport commands */
enum ovs_vport_cmd {
	OVS_VPORT_CMD_UNSPEC,
	OVS_VPORT_CMD_NEW,	/* Create new vport */
	OVS_VPORT_CMD_DEL,	/* Delete vport */
	OVS_VPORT_CMD_GET,	/* Get vport info */
	OVS_VPORT_CMD_SET	/* Modify vport */
};

/* Vport types */
enum ovs_vport_type {
	OVS_VPORT_TYPE_UNSPEC,
	OVS_VPORT_TYPE_NETDEV,		/* Existing network device */
	OVS_VPORT_TYPE_INTERNAL,	/* OVS-created internal device */
	OVS_VPORT_TYPE_GRE,		/* GRE tunnel */
	OVS_VPORT_TYPE_VXLAN,		/* VXLAN tunnel */
	OVS_VPORT_TYPE_GENEVE,		/* Geneve tunnel */
	__OVS_VPORT_TYPE_MAX
};
#define OVS_VPORT_TYPE_MAX (__OVS_VPORT_TYPE_MAX - 1)

/* Vport attributes */
enum ovs_vport_attr {
	OVS_VPORT_ATTR_UNSPEC,
	OVS_VPORT_ATTR_PORT_NO,		/* u32 port number within datapath */
	OVS_VPORT_ATTR_TYPE,		/* u32 OVS_VPORT_TYPE_* constant */
	OVS_VPORT_ATTR_NAME,		/* string name, up to IFNAMSIZ bytes */
	OVS_VPORT_ATTR_OPTIONS,		/* nested attributes, varies by type */
	OVS_VPORT_ATTR_UPCALL_PID,	/* u32 Netlink socket PID for upcalls */
	OVS_VPORT_ATTR_STATS,		/* struct ovs_vport_stats */
	OVS_VPORT_ATTR_PAD,
	OVS_VPORT_ATTR_IFINDEX,		/* s32 system ifindex */
	OVS_VPORT_ATTR_NETNSID,
	__OVS_VPORT_ATTR_MAX
};
#define OVS_VPORT_ATTR_MAX (__OVS_VPORT_ATTR_MAX - 1)

/* Vport statistics */
struct ovs_vport_stats {
	uint64_t rx_packets;	/* Total packets received */
	uint64_t tx_packets;	/* Total packets transmitted */
	uint64_t rx_bytes;	/* Total bytes received */
	uint64_t tx_bytes;	/* Total bytes transmitted */
	uint64_t rx_errors;	/* Bad packets received */
	uint64_t tx_errors;	/* Packet transmit problems */
	uint64_t rx_dropped;	/* No space in buffers */
	uint64_t tx_dropped;	/* No space available */
};

/* Flow commands */
enum ovs_flow_cmd {
	OVS_FLOW_CMD_UNSPEC,
	OVS_FLOW_CMD_NEW,	/* Install new flow */
	OVS_FLOW_CMD_DEL,	/* Delete flow */
	OVS_FLOW_CMD_GET,	/* Get flow info */
	OVS_FLOW_CMD_SET	/* Modify flow */
};

/* Packet commands */
enum ovs_packet_cmd {
	OVS_PACKET_CMD_UNSPEC,
	OVS_PACKET_CMD_MISS,	/* Flow table miss */
	OVS_PACKET_CMD_ACTION,	/* Userspace action */
	OVS_PACKET_CMD_EXECUTE	/* Execute actions */
};

/*
 * Global state
 */
static uint32_t ovs_datapath_family_id;
static uint32_t ovs_vport_family_id;
static uint32_t ovs_flow_family_id;
static uint32_t ovs_packet_family_id;

static struct mtx ovs_mutex;
MTX_SYSINIT(ovs_mutex, &ovs_mutex, "ovs global lock", MTX_DEF);

/*
 * Datapath structures
 */

/* Forward declarations */
struct ovs_datapath;
struct ovs_vport;

/*
 * Virtual port (vport) - represents a port in the datapath
 */
struct ovs_vport {
	LIST_ENTRY(ovs_vport) dp_list;	/* Link in datapath's vport list */
	struct ovs_datapath *dp;	/* Parent datapath */
	
	uint16_t port_no;		/* Port number (1-255) */
	uint32_t vport_type;		/* OVS_VPORT_TYPE_* */
	char name[IFNAMSIZ];		/* Port name */
	uint32_t upcall_pid;		/* Netlink PID for upcalls */
	
	/* Statistics */
	struct ovs_vport_stats stats;
	
	/* Type-specific data */
	struct ifnet *ifp;		/* For NETDEV type: attached ifnet */
					/* For INTERNAL type: created ifnet */
	
	/* Media info for INTERNAL type (required for SIOCGIFMEDIA ioctl) */
	struct ifmedia media;		/* Interface media structure */
};

struct ovs_datapath {
	LIST_ENTRY(ovs_datapath) list;	/* Link in global datapath list */
	int dp_ifindex;			/* Datapath interface index */
	char name[IFNAMSIZ];		/* Datapath name */
	struct mtx lock;		/* Datapath lock */
	uint32_t upcall_pid;		/* Userspace PID for upcalls */
	uint32_t user_features;		/* OVS_DP_F_* feature flags */
	
	/* Vports */
	LIST_HEAD(, ovs_vport) vports;	/* List of vports */
	uint16_t next_port_no;		/* Next available port number */
	
	/* Statistics */
	uint64_t n_hit;			/* Flow table hits */
	uint64_t n_missed;		/* Flow table misses */
	uint64_t n_lost;		/* Lost upcalls */
	uint64_t n_flows;		/* Number of flows */
};


/* Global datapath list */
static LIST_HEAD(, ovs_datapath) ovs_datapath_list;
static struct mtx ovs_datapath_list_lock;
static int ovs_next_dp_ifindex = 1;	/* Next available ifindex */

MTX_SYSINIT(ovs_dp_list_lock, &ovs_datapath_list_lock, "ovs_dp_list", MTX_DEF);

/*
 * Helper Functions for Datapath Management
 */

/* Find datapath by name (must hold ovs_datapath_list_lock) */
static struct ovs_datapath *
ovs_dp_find_by_name(const char *name)
{
	struct ovs_datapath *dp;

	LIST_FOREACH(dp, &ovs_datapath_list, list) {
		if (strcmp(dp->name, name) == 0)
			return dp;
	}
	return NULL;
}

/* Find datapath by ifindex (must hold ovs_datapath_list_lock) */
static struct ovs_datapath *
ovs_dp_find_by_ifindex(int ifindex)
{
	struct ovs_datapath *dp;

	LIST_FOREACH(dp, &ovs_datapath_list, list) {
		if (dp->dp_ifindex == ifindex)
			return dp;
	}
	return NULL;
}

/* Get string attribute value directly */
static const char *
ovs_get_attr_string(struct nlattr *nla)
{
	if (nla == NULL)
		return NULL;
	return (const char *)((char *)nla + NLA_HDRLEN);
}

/* Get uint32 attribute value directly */
static uint32_t
ovs_get_attr_uint32(struct nlattr *nla)
{
	if (nla == NULL)
		return 0;
	return *((uint32_t *)((char *)nla + NLA_HDRLEN));
}

/* Get int32 attribute value directly */
static int32_t
ovs_get_attr_int32(struct nlattr *nla)
{
	if (nla == NULL)
		return 0;
	return *((int32_t *)((char *)nla + NLA_HDRLEN));
}

/* Parse datapath attributes from netlink message */
static int
ovs_dp_parse_attrs(struct nlattr **attrs, struct nlmsghdr *hdr)
{
	struct nlattr *nla;
	int hdrlen, datalen, rem;
	char *data;
	
	printf("OVS: ovs_dp_parse_attrs: nlmsg_len=%u, nlmsg_type=%u\n", 
	       hdr->nlmsg_len, hdr->nlmsg_type);
	
	/* Initialize all attrs to NULL */
	memset(attrs, 0, sizeof(struct nlattr *) * (OVS_DP_ATTR_MAX + 1));
	
	/* Calculate data start and length 
	 * Skip: netlink header + generic netlink header 
	 * Check if ovs_header is present by examining if data looks like nlattr
	 * If first 2 bytes are a reasonable length (< 256) and third byte is a valid type, assume no ovs_header
	 */
	printf("OVS: DEBUG - NLMSG_HDRLEN=%lu, GENL_HDRLEN=%lu, sizeof(ovs_header)=%lu\n",
	       (unsigned long)NLMSG_HDRLEN, (unsigned long)GENL_HDRLEN, (unsigned long)sizeof(struct ovs_header));
	
	/* Try parsing without ovs_header first (offset 20) */
	char *test_data = (char *)hdr + NLMSG_HDRLEN + GENL_HDRLEN;
	struct nlattr *test_attr = (struct nlattr *)test_data;
	int remaining = hdr->nlmsg_len - (NLMSG_HDRLEN + GENL_HDRLEN);
	
	/* If it looks like a valid nlattr, assume no ovs_header */
	if (remaining >= sizeof(struct nlattr) && 
	    test_attr->nla_len > 0 && test_attr->nla_len <= remaining &&
	    test_attr->nla_type >= 0 && test_attr->nla_type <= OVS_DP_ATTR_MAX) {
		/* Likely no ovs_header - attributes start right after genlmsghdr */
		hdrlen = NLMSG_HDRLEN + GENL_HDRLEN;  /* 20 bytes */
		printf("OVS: Detected request WITHOUT ovs_header (attrs at offset 20)\n");
	} else {
		/* Include ovs_header */
		hdrlen = NLMSG_HDRLEN + GENL_HDRLEN + sizeof(struct ovs_header);  /* 24 bytes */
		printf("OVS: Detected request WITH ovs_header (attrs at offset 24)\n");
	}
	
	data = (char *)hdr + hdrlen;
	datalen = hdr->nlmsg_len - hdrlen;
	
	printf("OVS: ovs_dp_parse_attrs: hdrlen=%d, datalen=%d\n", hdrlen, datalen);
	
	/* Hex dump first 44 bytes of message */
	printf("OVS: Message hex dump: ");
	for (int i = 0; i < 44 && i < hdr->nlmsg_len; i++) {
		printf("%02x ", ((uint8_t *)hdr)[i]);
	}
	printf("\n");
	
	/* Parse attributes manually */
	rem = datalen;
	nla = (struct nlattr *)data;
	
	while (rem >= sizeof(*nla)) {
		int attrlen = NLA_ALIGN(nla->nla_len);
		int type = nla->nla_type;
		
		printf("OVS: Parsing attr: type=%d, len=%d, attrlen=%d, rem=%d\n",
		       type, nla->nla_len, attrlen, rem);
		
		/* Skip zero-length attributes to avoid infinite loop */
		if (attrlen == 0 || nla->nla_len < sizeof(*nla))
			break;
		
		if (attrlen > rem)
			break;
			
		if (type <= OVS_DP_ATTR_MAX)
			attrs[type] = nla;
		
		rem -= attrlen;
		nla = (struct nlattr *)((char *)nla + attrlen);
	}
	
	printf("OVS: ovs_dp_parse_attrs: parsing complete, found attrs\n");
	return 0;
}

/*
 * ============================================================================
 * VPORT HELPER FUNCTIONS
 * ============================================================================
 */

/* Find vport by name in datapath (must hold dp->lock) */
static struct ovs_vport *
ovs_vport_find_by_name(struct ovs_datapath *dp, const char *name)
{
	struct ovs_vport *vport;
	
	LIST_FOREACH(vport, &dp->vports, dp_list) {
		if (strcmp(vport->name, name) == 0)
			return vport;
	}
	return NULL;
}

/* Find vport by port_no in datapath (must hold dp->lock) */
static struct ovs_vport *
ovs_vport_find_by_port_no(struct ovs_datapath *dp, uint16_t port_no)
{
	struct ovs_vport *vport;
	
	LIST_FOREACH(vport, &dp->vports, dp_list) {
		if (vport->port_no == port_no)
			return vport;
	}
	return NULL;
}

/* Parse vport attributes from netlink message */
static int
ovs_vport_parse_attrs(struct nlattr **attrs, struct nlmsghdr *hdr)
{
	struct nlattr *nla;
	int hdrlen, datalen, rem;
	char *data;

	printf("OVS: >>>>>> PARSE_ATTRS: Entry (hdr=%p, nlmsg_len=%u)\n",
	       hdr, hdr ? hdr->nlmsg_len : 0);

	/* Initialize all attrs to NULL */
	memset(attrs, 0, sizeof(struct nlattr *) * (OVS_VPORT_ATTR_MAX + 1));
	printf("OVS: PARSE_ATTRS: Attrs array zeroed\n");

	/* Calculate data start and length
	 * Since we registered with header_size=0, the OVS header is treated as part
	 * of the attributes. We need to skip it manually to get to the real attrs.
	 * Skip: netlink header + generic netlink header + OVS header 
	 * Userspace sends: nlmsghdr(16) + genlmsghdr(4) + ovs_header(4) = 24 bytes */
	hdrlen = NLMSG_HDRLEN + GENL_HDRLEN + sizeof(struct ovs_header);  /* 16 + 4 + 4 = 24 */
	data = (char *)hdr + hdrlen;
	datalen = hdr->nlmsg_len - hdrlen;

	printf("OVS: PARSE_ATTRS: Starting parse at offset %d, datalen=%d\n", hdrlen, datalen);

	/* Parse attributes manually */
	rem = datalen;
	nla = (struct nlattr *)data;
	int attr_count = 0;

	while (rem >= sizeof(*nla)) {
		int attrlen = NLA_ALIGN(nla->nla_len);
		int type = nla->nla_type;

		printf("OVS: PARSE_ATTRS: Attr %d: type=%d, len=%d, rem=%d\n",
		       attr_count, type, nla->nla_len, rem);

		if (attrlen > rem) {
			printf("OVS: PARSE_ATTRS: Attr too long (%d > %d), stopping\n",
			       attrlen, rem);
			break;
		}

		if (type <= OVS_VPORT_ATTR_MAX) {
			attrs[type] = nla;
			printf("OVS: PARSE_ATTRS:   -> Stored as attrs[%d]\n", type);
		} else {
			printf("OVS: PARSE_ATTRS:   -> Type %d out of range (max=%d)\n",
			       type, OVS_VPORT_ATTR_MAX);
		}

		rem -= attrlen;
		nla = (struct nlattr *)((char *)nla + attrlen);
		attr_count++;
	}

	printf("OVS: PARSE_ATTRS: Completed successfully, parsed %d attrs, %d bytes\n",
	       attr_count, datalen - rem);

	return 0;
}

/* Build netlink reply for vport command */
static int
ovs_vport_build_reply(struct nl_writer *nw, struct nlmsghdr *hdr,
                      struct ovs_vport *vport, uint8_t cmd)
{
	struct genlmsghdr *ghdr;
	struct ovs_header *ovs_hdr;
	
	printf("OVS: Building vport reply for cmd=%d, vport='%s', type=%d, port_no=%d\n", 
	       cmd, vport->name, vport->vport_type, vport->port_no);
	
	/* Use nlmsg_add instead of nlmsg_reply to match datapath pattern */
	if (!nlmsg_add(nw, hdr->nlmsg_pid, hdr->nlmsg_seq, hdr->nlmsg_type,
	    0, sizeof(struct genlmsghdr)))
		return ENOMEM;
		
	ghdr = nlmsg_reserve_object(nw, struct genlmsghdr);
	if (ghdr == NULL)
		return ENOMEM;
	
	ghdr->cmd = cmd;
	ghdr->version = OVS_VPORT_VERSION;
	printf("OVS: Added genlmsghdr: cmd=%d, version=%d\n", cmd, OVS_VPORT_VERSION);
	
	/* Add OVS header - required for vport messages */
	ovs_hdr = nlmsg_reserve_object(nw, struct ovs_header);
	if (ovs_hdr == NULL)
		return ENOMEM;
	ovs_hdr->dp_ifindex = vport->dp->dp_ifindex;
	printf("OVS: Added ovs_header: dp_ifindex=%d\n", vport->dp->dp_ifindex);
	
	/* Add vport attributes */
	nlattr_add_u32(nw, OVS_VPORT_ATTR_PORT_NO, vport->port_no);
	printf("OVS: Added PORT_NO=%d\n", vport->port_no);
	
	nlattr_add_u32(nw, OVS_VPORT_ATTR_TYPE, vport->vport_type);
	printf("OVS: Added TYPE=%d\n", vport->vport_type);
	
	nlattr_add_string(nw, OVS_VPORT_ATTR_NAME, vport->name);
	printf("OVS: Added NAME='%s'\n", vport->name);
	
	/* CRITICAL: UPCALL_PID is REQUIRED in reply - userspace policy has no .optional=true
	 * Linux always includes it, so we must too. For INTERNAL vports, upcall_pid is 0. */
	nlattr_add_u32(nw, OVS_VPORT_ATTR_UPCALL_PID, vport->upcall_pid);
	printf("OVS: Added UPCALL_PID=%d (type=%d)\n", vport->upcall_pid, vport->vport_type);
	
	/* EXPERIMENTAL: Skip STATS in reply - might be causing parsing error
	 * TODO: Re-enable once we figure out why userspace can't parse it */
	/* nlattr_add(nw, OVS_VPORT_ATTR_STATS, sizeof(vport->stats), &vport->stats); */
	
	if (nlmsg_end(nw)) {
		uint8_t *msg_data = (uint8_t *)nw->data;
		uint32_t msg_len = ((struct nlmsghdr *)nw->data)->nlmsg_len;
		printf("OVS: Vport reply complete, total length=%u bytes\n", msg_len);
		printf("OVS: Reply hex dump: ");
		for (int i = 0; i < msg_len && i < 60; i++) {
			printf("%02x ", msg_data[i]);
		}
		printf("\n");
		return 0;
	}
	
	return ENOMEM;
}

/* Build netlink reply with datapath info */
static int
ovs_dp_build_reply(struct nl_writer *nw, struct nlmsghdr *hdr,
    struct ovs_datapath *dp, uint32_t cmd)
{
	struct ovs_dp_stats stats;
	struct ovs_header *ovs_hdr;
	
	printf("OVS: Building reply for cmd=%d, dp='%s'\n", cmd, dp->name);
	
	/* Use nlmsg_add with proper reply flags (no NLM_F_REQUEST) */
	if (!nlmsg_add(nw, hdr->nlmsg_pid, hdr->nlmsg_seq, hdr->nlmsg_type,
	    0, sizeof(struct genlmsghdr)))
		return ENOMEM;
		
	struct genlmsghdr *ghdr = nlmsg_reserve_object(nw, struct genlmsghdr);
	if (ghdr == NULL)
		return ENOMEM;
	
	ghdr->cmd = cmd;
	ghdr->version = OVS_DATAPATH_VERSION;
	printf("OVS: Added genlmsghdr: cmd=%d, version=%d (size=%lu)\n", 
	       cmd, OVS_DATAPATH_VERSION, sizeof(struct genlmsghdr));
	
	/* Add OVS header - FreeBSD userspace expects this immediately after genlmsghdr */
	ovs_hdr = nlmsg_reserve_object(nw, struct ovs_header);
	if (ovs_hdr == NULL)
		return ENOMEM;
	ovs_hdr->dp_ifindex = dp->dp_ifindex;
	printf("OVS: Added ovs_header: dp_ifindex=%d (size=%lu)\n", 
	       dp->dp_ifindex, sizeof(struct ovs_header));
	
	/* Add datapath attributes */
	nlattr_add_string(nw, OVS_DP_ATTR_NAME, dp->name);
	nlattr_add_u32(nw, OVS_DP_ATTR_UPCALL_PID, dp->upcall_pid);
	nlattr_add_s32(nw, OVS_DP_ATTR_IFINDEX, dp->dp_ifindex);
	nlattr_add_u32(nw, OVS_DP_ATTR_USER_FEATURES, dp->user_features);
	
	/* Add statistics */
	mtx_lock(&dp->lock);
	stats.n_hit = dp->n_hit;
	stats.n_missed = dp->n_missed;
	stats.n_lost = dp->n_lost;
	stats.n_flows = dp->n_flows;
	mtx_unlock(&dp->lock);
	
	nlattr_add(nw, OVS_DP_ATTR_STATS, sizeof(stats), &stats);
	
	if (nlmsg_end(nw)) {
		uint8_t *msg_data = (uint8_t *)nw->data;
		uint32_t msg_len = ((struct nlmsghdr *)nw->data)->nlmsg_len;
		printf("OVS: Reply complete, total message length=%u\n", msg_len);
		printf("OVS: First 60 bytes (hex): ");
		for (int i = 0; i < 60 && i < msg_len; i++) {
			printf("%02x ", msg_data[i]);
		}
		printf("\n");
		return 0;
	}
	
	printf("OVS: ERROR - nlmsg_end() failed\n");
	return ENOMEM;
}

/*
 * ============================================================================
 * DATAPATH COMMAND HANDLERS
 * ============================================================================
 */

static int
ovs_dp_cmd_new(struct nlmsghdr *hdr, struct nl_pstate *npt)
{
	struct nlattr *attrs[OVS_DP_ATTR_MAX + 1];
	struct ovs_datapath *dp = NULL;
	struct nl_writer *nw = npt->nw;
	const char *dp_name;
	uint32_t upcall_pid = 0;
	int error;
	
	printf("OVS: DP_CMD_NEW called\n");
	
	/* Parse attributes */
	error = ovs_dp_parse_attrs(attrs, hdr);
	if (error != 0) {
		printf("OVS: DP_CMD_NEW: Failed to parse attributes\n");
		return error;
	}
	
	/* Name is required */
	if (attrs[OVS_DP_ATTR_NAME] == NULL) {
		printf("OVS: DP_CMD_NEW: Missing OVS_DP_ATTR_NAME\n");
		return EINVAL;
	}
	
	dp_name = ovs_get_attr_string(attrs[OVS_DP_ATTR_NAME]);
	if (strlen(dp_name) >= IFNAMSIZ) {
		printf("OVS: DP_CMD_NEW: Name too long\n");
		return EINVAL;
	}
	
	/* Get optional upcall PID */
	if (attrs[OVS_DP_ATTR_UPCALL_PID] != NULL) {
		upcall_pid = ovs_get_attr_uint32(attrs[OVS_DP_ATTR_UPCALL_PID]);
	}
	
	/* Check if datapath already exists */
	mtx_lock(&ovs_datapath_list_lock);
	if (ovs_dp_find_by_name(dp_name) != NULL) {
		mtx_unlock(&ovs_datapath_list_lock);
		printf("OVS: DP_CMD_NEW: Datapath '%s' already exists\n", dp_name);
		return EEXIST;
	}
	
	/* Allocate new datapath */
	dp = malloc(sizeof(*dp), M_DEVBUF, M_NOWAIT | M_ZERO);
	if (dp == NULL) {
		mtx_unlock(&ovs_datapath_list_lock);
		printf("OVS: DP_CMD_NEW: Failed to allocate datapath\n");
		return ENOMEM;
	}
	
	/* Initialize datapath */
	dp->dp_ifindex = ovs_next_dp_ifindex++;
	strlcpy(dp->name, dp_name, sizeof(dp->name));
	dp->upcall_pid = upcall_pid;
	mtx_init(&dp->lock, "ovs_dp", NULL, MTX_DEF);
	
	/* Initialize vport list */
	LIST_INIT(&dp->vports);
	dp->next_port_no = 1;  /* Port 0 reserved, start from 1 */
	
	/* Get optional user features */
	if (attrs[OVS_DP_ATTR_USER_FEATURES] != NULL) {
		dp->user_features = ovs_get_attr_uint32(attrs[OVS_DP_ATTR_USER_FEATURES]);
	} else {
		dp->user_features = 0;  /* No features by default */
	}
	
	/* Initialize statistics */
	dp->n_hit = 0;
	dp->n_missed = 0;
	dp->n_lost = 0;
	dp->n_flows = 0;
	
	/* Add to global list */
	LIST_INSERT_HEAD(&ovs_datapath_list, dp, list);
	mtx_unlock(&ovs_datapath_list_lock);
	
	printf("OVS: Created datapath '%s' (ifindex=%d, upcall_pid=%u)\n",
	       dp->name, dp->dp_ifindex, dp->upcall_pid);
	
	/* Build reply */
	error = ovs_dp_build_reply(nw, hdr, dp, OVS_DP_CMD_NEW);
	if (error != 0) {
		printf("OVS: DP_CMD_NEW: Failed to build reply, error=%d\n", error);
		/* Datapath is already created, don't undo it */
	} else {
		printf("OVS: DP_CMD_NEW: Reply built successfully, returning 0\n");
	}
	
	return error;
}

static int
ovs_dp_cmd_del(struct nlmsghdr *hdr, struct nl_pstate *npt)
{
	struct nlattr *attrs[OVS_DP_ATTR_MAX + 1];
	struct ovs_datapath *dp = NULL;
	struct nl_writer *nw = npt->nw;
	struct ovs_header *ovs_hdr;
	const char *dp_name;
	int ifindex;
	int error;
	
	/* Extract OVS header */
	ovs_hdr = (struct ovs_header *)((char *)hdr + NLMSG_HDRLEN + GENL_HDRLEN);
	
	/* Parse attributes */
	error = ovs_dp_parse_attrs(attrs, hdr);
	if (error != 0) {
		printf("OVS: DP_CMD_DEL: Failed to parse attributes\n");
		return error;
	}
	
	/* Debug: Print which attributes were found */
	printf("OVS: DP_CMD_DEL: attrs[NAME]=%p, attrs[IFINDEX]=%p, ovs_hdr->dp_ifindex=%d\n",
	       attrs[OVS_DP_ATTR_NAME], attrs[OVS_DP_ATTR_IFINDEX], ovs_hdr->dp_ifindex);
	
	/* Look up datapath by name or ifindex */
	mtx_lock(&ovs_datapath_list_lock);
	
	if (attrs[OVS_DP_ATTR_NAME] != NULL) {
		dp_name = ovs_get_attr_string(attrs[OVS_DP_ATTR_NAME]);
		printf("OVS: DP_CMD_DEL: Looking up by name='%s'\n", dp_name);
		dp = ovs_dp_find_by_name(dp_name);
	} else if (attrs[OVS_DP_ATTR_IFINDEX] != NULL) {
		ifindex = ovs_get_attr_int32(attrs[OVS_DP_ATTR_IFINDEX]);
		printf("OVS: DP_CMD_DEL: Looking up by ifindex=%d from attr\n", ifindex);
		dp = ovs_dp_find_by_ifindex(ifindex);
	} else if (ovs_hdr->dp_ifindex != 0) {
		/* Try ovs_header dp_ifindex as fallback */
		printf("OVS: DP_CMD_DEL: Looking up by ifindex=%d from ovs_header\n", ovs_hdr->dp_ifindex);
		dp = ovs_dp_find_by_ifindex(ovs_hdr->dp_ifindex);
	} else {
		printf("OVS: DP_CMD_DEL: No NAME, IFINDEX attribute or dp_ifindex found!\n");
	}
	
	if (dp == NULL) {
		mtx_unlock(&ovs_datapath_list_lock);
		printf("OVS: DP_CMD_DEL: Datapath not found\n");
		return ENOENT;
	}
	
	/* Build reply before deleting */
	error = ovs_dp_build_reply(nw, hdr, dp, OVS_DP_CMD_DEL);
	
	/* Remove from list */
	LIST_REMOVE(dp, list);
	mtx_unlock(&ovs_datapath_list_lock);
	
	printf("OVS: Deleted datapath '%s' (ifindex=%d)\n", dp->name, dp->dp_ifindex);
	
	/* Clean up all vports */
	struct ovs_vport *vport, *vport_tmp;
	LIST_FOREACH_SAFE(vport, &dp->vports, dp_list, vport_tmp) {
		printf("OVS: Cleaning up vport '%s' (port_no=%u)\n", 
		       vport->name, vport->port_no);
		
		LIST_REMOVE(vport, dp_list);
		
		/* Type-specific cleanup */
		if (vport->vport_type == OVS_VPORT_TYPE_INTERNAL && vport->ifp != NULL) {
			/* TODO: Free internal interface using if_free() */
		}
		
		free(vport, M_DEVBUF);
	}
	
	/* Free datapath */
	mtx_destroy(&dp->lock);
	free(dp, M_DEVBUF);
	
	if (error != 0) {
		printf("OVS: DP_CMD_DEL: Failed to build reply\n");
	}
	
	return error;
}

static int
ovs_dp_cmd_get(struct nlmsghdr *hdr, struct nl_pstate *npt)
{
	struct nlattr *attrs[OVS_DP_ATTR_MAX + 1];
	struct ovs_datapath *dp = NULL;
	struct nl_writer *nw = npt->nw;
	const char *dp_name;
	int ifindex;
	int error;
	
	printf("OVS: DP_CMD_GET: flags=0x%04x, seq=%u, pid=%u\n", 
	       hdr->nlmsg_flags, hdr->nlmsg_seq, hdr->nlmsg_pid);
	
	/* Check if this is a DUMP request (enumerate all datapaths) */
	if (hdr->nlmsg_flags & NLM_F_DUMP) {
		int dp_count = 0;
		printf("OVS: DP_CMD_GET: Handling DUMP request\n");
		
		/* Set multi-message flag as required by FreeBSD netlink for DUMP */
		hdr->nlmsg_flags = hdr->nlmsg_flags | NLM_F_MULTI;
		
		mtx_lock(&ovs_datapath_list_lock);
		
		/* Iterate through all datapaths and send one reply for each */
		LIST_FOREACH(dp, &ovs_datapath_list, list) {
			dp_count++;
			printf("OVS: DP_CMD_GET: Dumping datapath '%s' (ifindex=%d)\n", dp->name, dp->dp_ifindex);
			error = ovs_dp_build_reply(nw, hdr, dp, OVS_DP_CMD_GET);
			if (error != 0) {
				printf("OVS: DP_CMD_GET: Failed to build dump reply for dp %s (error=%d)\n", dp->name, error);
				mtx_unlock(&ovs_datapath_list_lock);
				/* Send NLMSG_DONE even on error */
				nlmsg_end_dump(nw, error, hdr);
				return error;
			}
			printf("OVS: DP_CMD_GET: Successfully built and queued reply for '%s'\n", dp->name);
		}
		
		mtx_unlock(&ovs_datapath_list_lock);
		
		/* Send NLMSG_DONE to signal end of dump */
		if (!nlmsg_end_dump(nw, 0, hdr)) {
			printf("OVS: DP_CMD_GET: Failed to finalize dump\n");
			return ENOMEM;
		}
		
		printf("OVS: DP_CMD_GET: DUMP complete (%d datapaths)\n", dp_count);
		return 0;
	}
	
	/* Single datapath GET request */
	error = ovs_dp_parse_attrs(attrs, hdr);
	if (error != 0) {
		printf("OVS: DP_CMD_GET: Failed to parse attributes\n");
		return error;
	}
	
	/* Look up datapath by name or ifindex */
	mtx_lock(&ovs_datapath_list_lock);
	
	if (attrs[OVS_DP_ATTR_NAME] != NULL) {
		dp_name = ovs_get_attr_string(attrs[OVS_DP_ATTR_NAME]);
		dp = ovs_dp_find_by_name(dp_name);
	} else if (attrs[OVS_DP_ATTR_IFINDEX] != NULL) {
		ifindex = ovs_get_attr_int32(attrs[OVS_DP_ATTR_IFINDEX]);
		dp = ovs_dp_find_by_ifindex(ifindex);
	}
	
	if (dp == NULL) {
		mtx_unlock(&ovs_datapath_list_lock);
		printf("OVS: DP_CMD_GET: Datapath not found\n");
		return ENOENT;
	}
	
	/* Build reply */
	error = ovs_dp_build_reply(nw, hdr, dp, OVS_DP_CMD_GET);
	mtx_unlock(&ovs_datapath_list_lock);
	
	if (error != 0) {
		printf("OVS: DP_CMD_GET: Failed to build reply\n");
	}
	
	return error;
}

static int
ovs_dp_cmd_set(struct nlmsghdr *hdr, struct nl_pstate *npt)
{
	struct nlattr *attrs[OVS_DP_ATTR_MAX + 1];
	struct ovs_datapath *dp = NULL;
	struct nl_writer *nw = npt->nw;
	const char *dp_name;
	int ifindex;
	uint32_t old_features;
	int error;
	
	/* Parse attributes */
	error = ovs_dp_parse_attrs(attrs, hdr);
	if (error != 0) {
		printf("OVS: DP_CMD_SET: Failed to parse attributes\n");
		return error;
	}
	
	/* Look up datapath by name or ifindex */
	mtx_lock(&ovs_datapath_list_lock);
	
	if (attrs[OVS_DP_ATTR_NAME] != NULL) {
		dp_name = ovs_get_attr_string(attrs[OVS_DP_ATTR_NAME]);
		dp = ovs_dp_find_by_name(dp_name);
	} else if (attrs[OVS_DP_ATTR_IFINDEX] != NULL) {
		ifindex = ovs_get_attr_int32(attrs[OVS_DP_ATTR_IFINDEX]);
		dp = ovs_dp_find_by_ifindex(ifindex);
	}
	
	if (dp == NULL) {
		mtx_unlock(&ovs_datapath_list_lock);
		printf("OVS: DP_CMD_SET: Datapath not found\n");
		return ENOENT;
	}
	
	/* Update user features if provided */
	if (attrs[OVS_DP_ATTR_USER_FEATURES] != NULL) {
		old_features = dp->user_features;
		dp->user_features = ovs_get_attr_uint32(attrs[OVS_DP_ATTR_USER_FEATURES]);
		
		printf("OVS: Datapath '%s': Updated features 0x%x -> 0x%x\n",
		       dp->name, old_features, dp->user_features);
	}
	
	/* Build reply */
	error = ovs_dp_build_reply(nw, hdr, dp, OVS_DP_CMD_SET);
	mtx_unlock(&ovs_datapath_list_lock);
	
	if (error != 0) {
		printf("OVS: DP_CMD_SET: Failed to build reply\n");
	}
	
	return error;
}

/*
 * ============================================================================
 * INTERNAL INTERFACE OPERATIONS
 * ============================================================================
 */

/*
 * ovs_media_change - Handle media change requests
 * Called when ifconfig tries to change interface media type
 * For virtual interfaces, we don't allow media changes
 */
static int
ovs_media_change(struct ifnet *ifp __unused)
{
	/* Virtual interface - media cannot be changed */
	return (0);
}

/*
 * ovs_media_status - Report current media status
 * Called when ifconfig or netlink queries interface media state
 * This is CRITICAL - FreeBSD's netlink RTNL notifications call this
 * during if_attach(), so it MUST work before interface is fully initialized
 */
static void
ovs_media_status(struct ifnet *ifp __unused, struct ifmediareq *imr)
{
	/* Report as 10Gbps full-duplex Ethernet with active link */
	imr->ifm_status = IFM_AVALID | IFM_ACTIVE;
	imr->ifm_active = IFM_ETHER | IFM_10G_T | IFM_FDX;
}

/*
 * ovs_if_start - Dequeue and transmit packets (legacy interface)
 * Called by ifnet for legacy drivers that don't use if_transmit
 * We use if_transmit, so this should rarely/never be called
 */
static void
ovs_if_start(struct ifnet *ifp)
{
	/* No-op: we use if_transmit directly, not the old if_start method */
	(void)ifp;
}

/*
 * ovs_if_init - Initialize internal interface
 * Called when interface is brought up (ifconfig up)
 */
static void
ovs_if_init(void *arg)
{
	struct ifnet *ifp = (struct ifnet *)arg;
	
	ifp->if_drv_flags |= IFF_DRV_RUNNING;
	/* Link state will be set during attach */
}

/*
 * ovs_if_ioctl - Handle ioctl commands for internal interface
 * Called by ifconfig and other network utilities
 */
static int
ovs_if_ioctl(struct ifnet *ifp, u_long cmd, caddr_t data)
{
	struct ovs_vport *vport = ifp->if_softc;
	struct ifreq *ifr = (struct ifreq *)data;
	int error = 0;
	
	switch (cmd) {
	case SIOCSIFFLAGS:
		/* Handle interface up/down */
		if (ifp->if_flags & IFF_UP) {
			if (!(ifp->if_drv_flags & IFF_DRV_RUNNING)) {
				ifp->if_drv_flags |= IFF_DRV_RUNNING;
			}
		} else {
			if (ifp->if_drv_flags & IFF_DRV_RUNNING) {
				ifp->if_drv_flags &= ~IFF_DRV_RUNNING;
			}
		}
		break;
		
	case SIOCSIFMTU:
		/* Validate and set MTU */
		if (ifr->ifr_mtu < ETHERMIN || ifr->ifr_mtu > ETHERMTU_JUMBO) {
			error = EINVAL;
		} else {
			ifp->if_mtu = ifr->ifr_mtu;
		}
		break;
		
	case SIOCADDMULTI:
	case SIOCDELMULTI:
		/* Accept multicast changes (no-op for now) */
		break;
		
	case SIOCSIFMEDIA:
	case SIOCGIFMEDIA:
		/* Handle media ioctls using ifmedia subsystem */
		if (vport != NULL) {
			error = ifmedia_ioctl(ifp, ifr, &vport->media, cmd);
		} else {
			error = EINVAL;
		}
		break;
		
	default:
		error = ether_ioctl(ifp, cmd, data);
		break;
	}
	
	return (error);
}

/*
 * ovs_if_transmit - Transmit packet from internal interface
 * This will eventually feed packets to the flow table
 */
static int
ovs_if_transmit(struct ifnet *ifp, struct mbuf *m)
{
	struct ovs_vport *vport = ifp->if_softc;
	
	if (vport == NULL) {
		m_freem(m);
		return (ENETDOWN);
	}
	
	/* Update statistics */
	vport->stats.tx_packets++;
	vport->stats.tx_bytes += m->m_pkthdr.len;
	
	/* TODO: Feed packet to flow table for processing */
	/* For now, just drop the packet */
	m_freem(m);
	
	return (0);
}

/*
 * ovs_if_qflush - Flush transmit queue
 * Called when interface is being shut down
 */
static void
ovs_if_qflush(struct ifnet *ifp)
{
	/* Nothing to flush - we don't queue packets yet */
}

/*
 * ============================================================================
 * VPORT COMMAND HANDLERS
 * ============================================================================
 */

static int
ovs_vport_cmd_new(struct nlmsghdr *hdr, struct nl_pstate *npt)
{
	/* ABSOLUTE FIRST LINE - log entry with minimal operations */
	__asm__ __volatile__("nop");  /* Assembly NOP to ensure we reach here */
	printf("OVS: >>>>>> ENTRY: Function called, hdr=%p npt=%p\n", hdr, npt);
	printf("OVS: >>>>>> ENTRY: About to declare variables\n");

	struct nlattr *attrs[OVS_VPORT_ATTR_MAX + 1];
	struct ovs_header *ovs_hdr;
	struct ovs_datapath *dp = NULL;
	struct ovs_vport *vport = NULL;
	struct nl_writer *nw = npt->nw;
	const char *vport_name;
	uint32_t vport_type;
	uint32_t upcall_pid = 0;
	uint16_t port_no = 0;
	int error;
	int dp_ifindex = 1;  /* Default to 1 for testing */

	printf("OVS: DEBUG - VPORT_CMD_NEW variables declared\n");

	/* WORKAROUND: Try to get OVS header but don't crash if it's wrong */
	if (hdr && hdr->nlmsg_len >= NLMSG_HDRLEN + GENL_HDRLEN + sizeof(struct ovs_header)) {
		ovs_hdr = (struct ovs_header *)((char *)hdr + NLMSG_HDRLEN + GENL_HDRLEN);
		dp_ifindex = ovs_hdr->dp_ifindex;
		printf("OVS: DEBUG - OVS header extracted, dp_ifindex=%d\n", dp_ifindex);
	} else {
		printf("OVS: DEBUG - No OVS header or too short, using default dp_ifindex=1\n");
	}
	
	/* Parse vport attributes */
	printf("OVS: DEBUG - About to parse vport attributes\n");
	error = ovs_vport_parse_attrs(attrs, hdr);
	if (error != 0) {
		printf("OVS: VPORT_CMD_NEW: Failed to parse attributes\n");
		return error;
	}
	printf("OVS: DEBUG - Attributes parsed successfully\n");
	
	/* WORKAROUND for FreeBSD netlink bug: Map attribute type 7 (PAD) to UPCALL_PID (5)
	 * FreeBSD's netlink crashes when it sees TYPE=102 combined with UPCALL_PID attribute type 5,
	 * so userspace sends UPCALL_PID at attribute type 7 (PAD, unused) and we map it here.
	 * We modify the actual nla_type field in the attribute structure, not just the pointer. */
	if (attrs[OVS_VPORT_ATTR_PAD] != NULL && attrs[OVS_VPORT_ATTR_UPCALL_PID] == NULL) {
		printf("OVS: WORKAROUND - Found UPCALL_PID at attribute type 7 (PAD), rewriting to type 5\n");
		/* Rewrite the type field in the actual nlattr structure */
		attrs[OVS_VPORT_ATTR_PAD]->nla_type = OVS_VPORT_ATTR_UPCALL_PID;
		/* Now store it at the correct index */
		attrs[OVS_VPORT_ATTR_UPCALL_PID] = attrs[OVS_VPORT_ATTR_PAD];
		attrs[OVS_VPORT_ATTR_PAD] = NULL;  /* Clear the temporary slot */
	}
	
	/* Validate required attributes: NAME, TYPE
	 * UPCALL_PID is optional for INTERNAL vports as workaround */
	printf("OVS: DEBUG - Validating required attributes\n");
	if (attrs[OVS_VPORT_ATTR_NAME] == NULL) {
		printf("OVS: VPORT_CMD_NEW: Missing OVS_VPORT_ATTR_NAME\n");
		return EINVAL;
	}
	if (attrs[OVS_VPORT_ATTR_TYPE] == NULL) {
		printf("OVS: VPORT_CMD_NEW: Missing OVS_VPORT_ATTR_TYPE\n");
		return EINVAL;
	}
	
	printf("OVS: DEBUG - All required attributes present, extracting values\n");
	vport_name = ovs_get_attr_string(attrs[OVS_VPORT_ATTR_NAME]);
	vport_type = ovs_get_attr_uint32(attrs[OVS_VPORT_ATTR_TYPE]);
	
	/* Extract UPCALL_PID if present */
	if (attrs[OVS_VPORT_ATTR_UPCALL_PID] != NULL) {
		upcall_pid = ovs_get_attr_uint32(attrs[OVS_VPORT_ATTR_UPCALL_PID]);
	}

	printf("OVS: DEBUG - Parsed attributes: name=%s, type=%u, upcall_pid=%u\n",
	       vport_name, vport_type, upcall_pid);

	/* WORKAROUND: Map type 102 to INTERNAL (2) */
	if (vport_type == 102) {
		printf("OVS: WORKAROUND - Mapping type 102 to INTERNAL (2)\n");
		vport_type = OVS_VPORT_TYPE_INTERNAL;
	}
	
	/* Validate vport name length */
	if (strlen(vport_name) >= IFNAMSIZ) {
		printf("OVS: VPORT_CMD_NEW: Name too long\n");
		return EINVAL;
	}
	
	/* Validate vport type (for now, only NETDEV and INTERNAL) */
	if (vport_type != OVS_VPORT_TYPE_NETDEV && 
	    vport_type != OVS_VPORT_TYPE_INTERNAL) {
		printf("OVS: VPORT_CMD_NEW: Unsupported vport type %u\n", vport_type);
		return EOPNOTSUPP;
	}
	
	/* Get optional port_no */
	if (attrs[OVS_VPORT_ATTR_PORT_NO] != NULL) {
		port_no = (uint16_t)ovs_get_attr_uint32(attrs[OVS_VPORT_ATTR_PORT_NO]);
		printf("OVS: DEBUG - Port number specified: %u\n", port_no);
	}
	
	/* Find datapath */
	printf("OVS: DEBUG - Acquiring datapath list lock\n");
	mtx_lock(&ovs_datapath_list_lock);
	printf("OVS: DEBUG - Lock acquired, finding datapath by ifindex=%d\n", dp_ifindex);
	dp = ovs_dp_find_by_ifindex(dp_ifindex);
	if (dp == NULL) {
		mtx_unlock(&ovs_datapath_list_lock);
		printf("OVS: VPORT_CMD_NEW: Datapath with ifindex=%d not found\n",
		       dp_ifindex);
		return ENODEV;
	}
	
	printf("OVS: DEBUG - Found datapath, acquiring lock\n");
	mtx_lock(&dp->lock);
	printf("OVS: DEBUG - Lock acquired, checking for existing vport\n");
	
	/* Check if vport with this name already exists */
	if (ovs_vport_find_by_name(dp, vport_name) != NULL) {
		mtx_unlock(&dp->lock);
		mtx_unlock(&ovs_datapath_list_lock);
		printf("OVS: VPORT_CMD_NEW: Vport '%s' already exists\n", vport_name);
		return EEXIST;
	}
	
	/* Allocate or find port number */
	printf("OVS: DEBUG - Allocating port number\n");
	if (port_no != 0) {
		/* User specified port number - check if available */
		if (ovs_vport_find_by_port_no(dp, port_no) != NULL) {
			mtx_unlock(&dp->lock);
			mtx_unlock(&ovs_datapath_list_lock);
			printf("OVS: VPORT_CMD_NEW: Port number %u already in use\n", port_no);
			return EEXIST;
		}
		printf("OVS: DEBUG - Using specified port number %u\n", port_no);
	} else {
		/* Auto-assign port number */
		port_no = dp->next_port_no;
		
		/* Find next available port (skip port 0, which is reserved) */
		while (port_no < 256 && ovs_vport_find_by_port_no(dp, port_no) != NULL) {
			port_no++;
		}
		
		if (port_no >= 256) {
			mtx_unlock(&dp->lock);
			mtx_unlock(&ovs_datapath_list_lock);
			printf("OVS: VPORT_CMD_NEW: No available port numbers\n");
			return ENOSPC;
		}
		
		printf("OVS: DEBUG - Auto-assigned port number %u\n", port_no);
		dp->next_port_no = port_no + 1;
	}
	
	/* Allocate vport structure */
	printf("OVS: DEBUG - Allocating vport structure\n");
	vport = malloc(sizeof(*vport), M_DEVBUF, M_NOWAIT | M_ZERO);
	if (vport == NULL) {
		mtx_unlock(&dp->lock);
		mtx_unlock(&ovs_datapath_list_lock);
		printf("OVS: VPORT_CMD_NEW: Failed to allocate vport\n");
		return ENOMEM;
	}
	printf("OVS: DEBUG - Vport structure allocated successfully\n");
	
	/* Initialize vport */
	vport->dp = dp;
	vport->port_no = port_no;
	vport->vport_type = vport_type;
	printf("OVS: DEBUG - Vport initialized, type=%d, name=%s\n", vport_type, vport_name);
	strlcpy(vport->name, vport_name, sizeof(vport->name));
	vport->upcall_pid = upcall_pid;
	
	/* Initialize statistics */
	memset(&vport->stats, 0, sizeof(vport->stats));
	
	/* Type-specific initialization */
	vport->ifp = NULL;  /* Will be set later for NETDEV/INTERNAL */
	
	/* For NETDEV type: find existing interface */
	if (vport_type == OVS_VPORT_TYPE_NETDEV) {
		vport->ifp = ifunit(vport_name);
		if (vport->ifp == NULL) {
			printf("OVS: VPORT_CMD_NEW: Interface '%s' not found\n", vport_name);
			free(vport, M_DEVBUF);
			mtx_unlock(&dp->lock);
			mtx_unlock(&ovs_datapath_list_lock);
			return (ENOENT);
		}
		if_ref(vport->ifp);  /* Increment reference count */
		printf("OVS: VPORT_CMD_NEW: Attached to interface %s\n", vport_name);
	}
	
	/* For INTERNAL type: Check if we should attach existing or create new */
	printf("OVS: DEBUG - About to check INTERNAL type, vport_type=%d\n", vport_type);
	if (vport_type == OVS_VPORT_TYPE_INTERNAL) {
		struct ifnet *ifp;
		uint8_t mac[ETHER_ADDR_LEN];
		int saved_dp_ifindex;

		printf("OVS: INTERNAL: Step 1 - Checking attach vs create mode\n");
		
		/* HYBRID APPROACH: Check if IFINDEX attribute is present */
		if (attrs[OVS_VPORT_ATTR_IFINDEX] != NULL) {
			/* ATTACH MODE: Interface exists, just link it to datapath */
			int ifindex = ovs_get_attr_int32(attrs[OVS_VPORT_ATTR_IFINDEX]);
			
			printf("OVS: INTERNAL (ATTACH MODE): ifindex=%d provided, attaching existing interface\n", ifindex);
			
			/* Find interface by index */
			ifp = ifnet_byindex(ifindex);
			if (ifp == NULL) {
				/* Try by name as fallback */
				ifp = ifunit(vport_name);
				if (ifp == NULL) {
					printf("OVS: VPORT_CMD_NEW: Interface with ifindex=%d or name='%s' not found\n",
					       ifindex, vport_name);
					free(vport, M_DEVBUF);
					mtx_unlock(&dp->lock);
					mtx_unlock(&ovs_datapath_list_lock);
					return (ENODEV);
				}
			}
			
			printf("OVS: INTERNAL (ATTACH MODE): Found interface %s (ifindex=%d)\n",
			       ifp->if_xname, ifp->if_index);
			
			/* Attach existing interface to vport */
			vport->ifp = ifp;
			if_ref(ifp);  /* Increment reference count */
			
			printf("OVS: INTERNAL (ATTACH MODE): Successfully attached interface %s\n", ifp->if_xname);
			
			/* Skip to reply building - no interface creation needed */
			goto skip_interface_creation;
		}
		
		/* CREATE MODE: No IFINDEX, must create new interface */
		/* This path creates a new interface via kernel netlink API */
		printf("OVS: INTERNAL (CREATE MODE): No IFINDEX attribute, creating new interface '%s'\n", vport_name);
		printf("OVS: INTERNAL (CREATE MODE): Kernel will create interface and attach to datapath\n");

		/* Check if interface name already exists */
		if (ifunit(vport_name) != NULL) {
			printf("OVS: VPORT_CMD_NEW: Interface '%s' already exists\n", vport_name);
			free(vport, M_DEVBUF);
			mtx_unlock(&dp->lock);
			mtx_unlock(&ovs_datapath_list_lock);
			return (EEXIST);
		}

		/* Save dp_ifindex for later re-lookup */
		saved_dp_ifindex = dp->dp_ifindex;

		printf("OVS: INTERNAL: Step 2 - Unlocking early to do interface setup\n");

		/*
		 * CRITICAL FIX: Unlock EARLY before any potentially sleeping operations
		 * We'll re-lookup the datapath later after interface is created
		 */
		mtx_unlock(&dp->lock);
		mtx_unlock(&ovs_datapath_list_lock);

		printf("OVS: INTERNAL: Step 3 - Allocating interface\n");

		/* Allocate interface structure (no locks held) */
		ifp = if_alloc(IFT_ETHER);
		if (ifp == NULL) {
			printf("OVS: VPORT_CMD_NEW: if_alloc() failed for '%s'\n", vport_name);
			free(vport, M_DEVBUF);
			return (ENOMEM);
		}

		printf("OVS: INTERNAL: Step 4 - Configuring interface properties\n");

		/* Set interface name */
		strlcpy(ifp->if_xname, vport_name, IFNAMSIZ);
		
		/* 
		 * CRITICAL FIX: Set if_dname (driver name) and if_dunit (unit number)
		 * 
		 * Problem: FreeBSD's RTNL notification system calls ifc_dump_ifp_nl()
		 * which calls ifc_find_cloner(ifp->if_dname). If if_dname is NULL,
		 * this causes a NULL pointer dereference → KERNEL PANIC!
		 * 
		 * Solution: Set if_dname to "ovs" (our driver name) and if_dunit to 0.
		 * This tells FreeBSD this is an OVS-managed interface.
		 */
		ifp->if_dname = "ovs";
		ifp->if_dunit = 0;

		/* Set interface flags */
		ifp->if_flags = IFF_BROADCAST | IFF_SIMPLEX | IFF_MULTICAST;
		ifp->if_capabilities = 0;
		ifp->if_capenable = 0;

	/* Set MTU */
	ifp->if_mtu = ETHERMTU;

	/* Set baudrate to 10 Gbps (same as if_epair) */
	ifp->if_baudrate = IF_Gbps(10);

	/* Set Ethernet address length (CRITICAL - required by if_attach_internal) */
	ifp->if_addrlen = ETHER_ADDR_LEN;

	/* Set interface operations */
	ifp->if_init = ovs_if_init;
	ifp->if_ioctl = ovs_if_ioctl;
	ifp->if_start = ovs_if_start;  /* Legacy start method (we use if_transmit) */
	ifp->if_transmit = ovs_if_transmit;
	ifp->if_qflush = ovs_if_qflush;

	printf("OVS: INTERNAL: Step 5 - Generating MAC address\n");

		/* Generate random MAC address (locally administered) */
		mac[0] = 0x02;  /* Locally administered unicast */
		arc4rand(&mac[1], ETHER_ADDR_LEN - 1, 0);

		printf("OVS: INTERNAL: Step 5.5 - Linking vport to interface BEFORE attach\n");

		/*
		 * CRITICAL: Link vport to interface BEFORE calling if_attach()
		 * The attach functions may trigger callbacks (if_init, if_transmit)
		 * that dereference ifp->if_softc, so it MUST be set first!
		 */
		ifp->if_softc = vport;
		vport->ifp = ifp;

		printf("OVS: INTERNAL: Step 5.6 - Initializing interface media\n");

		/*
		 * CRITICAL FIX: Initialize ifmedia BEFORE if_attach()
		 * 
		 * Problem: When if_attach() is called, FreeBSD sends RTNL netlink
		 * notifications about the new interface. These notifications trigger
		 * dump_iface() which calls get_operstate_ether() which does:
		 *   if_ioctl(ifp, SIOCGIFMEDIA, ...)
		 * 
		 * If ifmedia is not initialized, the ioctl handler returns EINVAL
		 * and worse, the kernel may dereference NULL pointers trying to
		 * access uninitialized media structures → KERNEL PANIC
		 * 
		 * Solution: Initialize ifmedia before if_attach() so SIOCGIFMEDIA
		 * works during RTNL notifications. This is what all proper FreeBSD
		 * virtual ethernet drivers do (if_epair, if_lagg, if_vxlan, etc.)
		 */
	ifmedia_init(&vport->media, 0, ovs_media_change, ovs_media_status);
	ifmedia_add(&vport->media, IFM_ETHER | IFM_10G_T | IFM_FDX, 0, NULL);
	ifmedia_set(&vport->media, IFM_ETHER | IFM_10G_T | IFM_FDX);

	printf("OVS: INTERNAL: Step 5.7 - Initializing send queue\n");

	/*
	 * CRITICAL FIX: Initialize send queue before if_attach()
	 * 
	 * FreeBSD requires transmit queues to be properly initialized before
	 * the interface is attached. Without this, attempts to transmit on
	 * the interface (even during initialization) can cause crashes.
	 * 
	 * Reference: sys/net/if_epair.c does this same initialization
	 */
	if_setsendqlen(ifp, ifqmaxlen);
	if_setsendqready(ifp);

	printf("OVS: INTERNAL: Step 5.8 - Re-locking to add vport to list BEFORE if_attach\n");

	/*
	 * CRITICAL FIX: Add vport to datapath list BEFORE if_attach()
	 * 
	 * Problem: if_attach() and ether_ifattach() trigger RTNL notifications
	 * which call dump_iface(). This may try to look up the vport by interface,
	 * and if the vport isn't in the list yet, it can cause crashes.
	 *
	 * Solution: Add vport to list while still holding locks, BEFORE calling
	 * if_attach(). This way RTNL notifications can safely access the vport.
	 */
	mtx_lock(&ovs_datapath_list_lock);
	dp = ovs_dp_find_by_ifindex(saved_dp_ifindex);
	if (dp == NULL) {
		printf("OVS: INTERNAL: Datapath disappeared during vport creation\n");
		mtx_unlock(&ovs_datapath_list_lock);
		if_free(ifp);
		free(vport, M_DEVBUF);
		return (ENODEV);
	}
	
	/* FIX #9: Update vport->dp to point to the re-looked-up datapath.
	 * The old dp pointer is stale after we unlocked. */
	vport->dp = dp;

	mtx_lock(&dp->lock);
	
	/* 
	 * CRITICAL FIX: Update vport->dp to new lookup result!
	 * 
	 * We set vport->dp earlier (line 1240), but then unlocked and re-looked up dp.
	 * The old dp pointer in vport->dp may be stale/invalid now.
	 * MUST update vport->dp to point to the newly looked-up dp!
	 */
	vport->dp = dp;
	
	/* Check if vport name was taken while we were unlocked */
	if (ovs_vport_find_by_name(dp, vport_name) != NULL) {
		printf("OVS: INTERNAL: Vport '%s' created by another thread\n", vport_name);
		mtx_unlock(&dp->lock);
		mtx_unlock(&ovs_datapath_list_lock);
		if_free(ifp);
		free(vport, M_DEVBUF);
		return (EEXIST);
	}

	/* Add vport to datapath's list NOW, before if_attach() */
	LIST_INSERT_HEAD(&dp->vports, vport, dp_list);
	
	printf("OVS: INTERNAL: Vport added to list, now unlocking for ether_ifattach()\n");
	
	mtx_unlock(&dp->lock);
	mtx_unlock(&ovs_datapath_list_lock);

	printf("OVS: INTERNAL: Step 6 - Attaching Ethernet layer (includes if_attach)\n");

	/*
	 * FIX #10: Remove double attachment bug
	 * 
	 * Root cause: We were calling BOTH if_attach() AND ether_ifattach().
	 * This caused "if_attachdomain1 called more than once" warning and
	 * corrupted kernel structures, leading to crashes when processing
	 * subsequent netlink messages.
	 * 
	 * Solution: Only call ether_ifattach(), which internally calls if_attach().
	 * This is the standard pattern in FreeBSD network drivers (if_epair, etc.)
	 * 
	 * Before Fix #10:
	 *   if_attach(ifp);      // Manual attachment
	 *   ether_ifattach(ifp, mac);  // Ethernet layer (calls if_attach again!)
	 * 
	 * After Fix #10:
	 *   ether_ifattach(ifp, mac);  // Does everything (correct!)
	 */
	ether_ifattach(ifp, mac);

	printf("OVS: INTERNAL: Step 7 - Interface attached successfully\n");
	printf("OVS: INTERNAL: Created interface '%s' (MAC: %02x:%02x:%02x:%02x:%02x:%02x)\n",
	       vport_name, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

	printf("OVS: INTERNAL: Step 9 - Re-locking to build reply\n");

	/* Re-acquire locks to build reply */
	mtx_lock(&ovs_datapath_list_lock);
	dp = ovs_dp_find_by_ifindex(saved_dp_ifindex);
	if (dp == NULL) {
		printf("OVS: INTERNAL: CRITICAL - Datapath disappeared after ether_ifattach!\n");
		mtx_unlock(&ovs_datapath_list_lock);
		/*
		 * FIX #10: Cleanup should match attachment
		 * Only call ether_ifdetach(), which handles if_detach() internally
		 */
		ether_ifdetach(ifp);
		if_free(ifp);
		/* NOTE: vport already in list, need to remove it */
		/* But datapath is gone, so just free vport */
		free(vport, M_DEVBUF);
		return (ENODEV);
	}

	mtx_lock(&dp->lock);
	
	/* 
	 * CRITICAL FIX: Update vport->dp again after second re-lookup!
	 * Same reason as before - dp pointer may have changed.
	 */
	vport->dp = dp;

	}  /* End of INTERNAL vport creation */

skip_interface_creation:
	printf("OVS: Created vport '%s' (port_no=%u, type=%u, upcall_pid=%u) on datapath '%s'\n",
	       vport->name, vport->port_no, vport->vport_type, vport->upcall_pid, dp->name);
	
	/* Build reply */
	error = ovs_vport_build_reply(nw, hdr, vport, OVS_VPORT_CMD_NEW);
	
	mtx_unlock(&dp->lock);
	mtx_unlock(&ovs_datapath_list_lock);
	
	if (error != 0) {
		printf("OVS: VPORT_CMD_NEW: Failed to build reply\n");
	}
	
	return error;
}

static int
ovs_vport_cmd_del(struct nlmsghdr *hdr, struct nl_pstate *npt)
{
	struct nlattr *attrs[OVS_VPORT_ATTR_MAX + 1];
	struct ovs_header *ovs_hdr;
	struct ovs_datapath *dp = NULL;
	struct ovs_vport *vport = NULL;
	struct nl_writer *nw = npt->nw;
	const char *vport_name = NULL;
	uint16_t port_no = 0;
	int error;
	
	/* Get OVS header (after netlink header + generic netlink header) */
	ovs_hdr = (struct ovs_header *)((char *)hdr + NLMSG_HDRLEN + GENL_HDRLEN);
	
	/* Parse vport attributes */
	error = ovs_vport_parse_attrs(attrs, hdr);
	if (error != 0) {
		printf("OVS: VPORT_CMD_DEL: Failed to parse attributes\n");
		return error;
	}
	
	/* Find datapath */
	mtx_lock(&ovs_datapath_list_lock);
	dp = ovs_dp_find_by_ifindex(ovs_hdr->dp_ifindex);
	if (dp == NULL) {
		mtx_unlock(&ovs_datapath_list_lock);
		printf("OVS: VPORT_CMD_DEL: Datapath with ifindex=%d not found\n",
		       ovs_hdr->dp_ifindex);
		return ENODEV;
	}
	
	mtx_lock(&dp->lock);
	
	/* Look up vport by name or port_no */
	if (attrs[OVS_VPORT_ATTR_NAME] != NULL) {
		vport_name = ovs_get_attr_string(attrs[OVS_VPORT_ATTR_NAME]);
		vport = ovs_vport_find_by_name(dp, vport_name);
	} else if (attrs[OVS_VPORT_ATTR_PORT_NO] != NULL) {
		port_no = (uint16_t)ovs_get_attr_uint32(attrs[OVS_VPORT_ATTR_PORT_NO]);
		vport = ovs_vport_find_by_port_no(dp, port_no);
	}
	
	if (vport == NULL) {
		mtx_unlock(&dp->lock);
		mtx_unlock(&ovs_datapath_list_lock);
		printf("OVS: VPORT_CMD_DEL: Vport not found\n");
		return ENOENT;
	}
	
	/* Build reply before removing (need vport data) */
	error = ovs_vport_build_reply(nw, hdr, vport, OVS_VPORT_CMD_DEL);
	if (error != 0) {
		mtx_unlock(&dp->lock);
		mtx_unlock(&ovs_datapath_list_lock);
		printf("OVS: VPORT_CMD_DEL: Failed to build reply\n");
		return error;
	}
	
	printf("OVS: Deleting vport '%s' (port_no=%u) from datapath '%s'\n",
	       vport->name, vport->port_no, dp->name);
	
	/* Remove from datapath's list */
	LIST_REMOVE(vport, dp_list);
	
	/* Type-specific cleanup */
	if (vport->vport_type == OVS_VPORT_TYPE_NETDEV && vport->ifp != NULL) {
		/* Release reference to external interface */
		if_rele(vport->ifp);
		printf("OVS: VPORT_CMD_DEL: Released reference to NETDEV interface\n");
	}
	
	if (vport->vport_type == OVS_VPORT_TYPE_INTERNAL && vport->ifp != NULL) {
		struct ifnet *ifp = vport->ifp;
		
		/* TODO: Detach BPF later - bpfdetach(ifp); */
		
		/* Detach Ethernet layer */
		ether_ifdetach(ifp);
		
		/* Detach from network stack */
		if_detach(ifp);
		
		/* Free interface structure */
		if_free(ifp);
		
		printf("OVS: VPORT_CMD_DEL: Destroyed internal interface %s\n", vport->name);
	}
	
	/* Free vport structure */
	free(vport, M_DEVBUF);
	
	mtx_unlock(&dp->lock);
	mtx_unlock(&ovs_datapath_list_lock);
	
	return 0;
}

static int
ovs_vport_cmd_get(struct nlmsghdr *hdr, struct nl_pstate *npt)
{
	struct nlattr *attrs[OVS_VPORT_ATTR_MAX + 1];
	struct ovs_header *ovs_hdr;
	struct ovs_datapath *dp = NULL;
	struct ovs_vport *vport = NULL;
	struct nl_writer *nw = npt->nw;
	const char *vport_name = NULL;
	uint16_t port_no = 0;
	int error;
	
	/* Get OVS header (after netlink header + generic netlink header) */
	ovs_hdr = (struct ovs_header *)((char *)hdr + NLMSG_HDRLEN + GENL_HDRLEN);
	
	/* Check if this is a DUMP request (enumerate all vports in a datapath) */
	if (hdr->nlmsg_flags & NLM_F_DUMP) {
		printf("OVS: VPORT_CMD_GET: Handling DUMP request for dp_ifindex=%d\n", 
		       ovs_hdr->dp_ifindex);
		
		/* Set multi-message flag as required by FreeBSD netlink for DUMP */
		hdr->nlmsg_flags = hdr->nlmsg_flags | NLM_F_MULTI;
		
		/* Find datapath */
		mtx_lock(&ovs_datapath_list_lock);
		dp = ovs_dp_find_by_ifindex(ovs_hdr->dp_ifindex);
		if (dp == NULL) {
			mtx_unlock(&ovs_datapath_list_lock);
			printf("OVS: VPORT_CMD_GET: Datapath with ifindex=%d not found\n",
			       ovs_hdr->dp_ifindex);
			/* Send NLMSG_DONE even on error */
			nlmsg_end_dump(nw, ENODEV, hdr);
			return ENODEV;
		}
		
		mtx_lock(&dp->lock);
		
		/* Iterate through all vports in this datapath and send one reply for each */
		LIST_FOREACH(vport, &dp->vports, dp_list) {
			error = ovs_vport_build_reply(nw, hdr, vport, OVS_VPORT_CMD_GET);
			if (error != 0) {
				printf("OVS: VPORT_CMD_GET: Failed to build dump reply for vport %s\n",
				       vport->name);
				mtx_unlock(&dp->lock);
				mtx_unlock(&ovs_datapath_list_lock);
				/* Send NLMSG_DONE even on error */
				nlmsg_end_dump(nw, error, hdr);
				return error;
			}
		}
		
		mtx_unlock(&dp->lock);
		mtx_unlock(&ovs_datapath_list_lock);
		
		/* Send NLMSG_DONE to signal end of dump */
		if (!nlmsg_end_dump(nw, 0, hdr)) {
			printf("OVS: VPORT_CMD_GET: Failed to finalize dump\n");
			return ENOMEM;
		}
		
		printf("OVS: VPORT_CMD_GET: DUMP complete\n");
		return 0;
	}
	
	/* Single vport GET request */
	error = ovs_vport_parse_attrs(attrs, hdr);
	if (error != 0) {
		printf("OVS: VPORT_CMD_GET: Failed to parse attributes\n");
		return error;
	}
	
	/* Find datapath */
	mtx_lock(&ovs_datapath_list_lock);
	dp = ovs_dp_find_by_ifindex(ovs_hdr->dp_ifindex);
	if (dp == NULL) {
		mtx_unlock(&ovs_datapath_list_lock);
		printf("OVS: VPORT_CMD_GET: Datapath with ifindex=%d not found\n",
		       ovs_hdr->dp_ifindex);
		return ENODEV;
	}
	
	mtx_lock(&dp->lock);
	
	/* Look up vport by name or port_no */
	if (attrs[OVS_VPORT_ATTR_NAME] != NULL) {
		vport_name = ovs_get_attr_string(attrs[OVS_VPORT_ATTR_NAME]);
		vport = ovs_vport_find_by_name(dp, vport_name);
	} else if (attrs[OVS_VPORT_ATTR_PORT_NO] != NULL) {
		port_no = (uint16_t)ovs_get_attr_uint32(attrs[OVS_VPORT_ATTR_PORT_NO]);
		vport = ovs_vport_find_by_port_no(dp, port_no);
	}
	
	if (vport == NULL) {
		mtx_unlock(&dp->lock);
		mtx_unlock(&ovs_datapath_list_lock);
		printf("OVS: VPORT_CMD_GET: Vport not found\n");
		return ENOENT;
	}
	
	/* Build reply with vport info */
	error = ovs_vport_build_reply(nw, hdr, vport, OVS_VPORT_CMD_GET);
	
	mtx_unlock(&dp->lock);
	mtx_unlock(&ovs_datapath_list_lock);
	
	if (error != 0) {
		printf("OVS: VPORT_CMD_GET: Failed to build reply\n");
	}
	
	return error;
}

static int
ovs_vport_cmd_set(struct nlmsghdr *hdr, struct nl_pstate *npt)
{
	struct nlattr *attrs[OVS_VPORT_ATTR_MAX + 1];
	struct ovs_header *ovs_hdr;
	struct ovs_datapath *dp = NULL;
	struct ovs_vport *vport = NULL;
	struct nl_writer *nw = npt->nw;
	const char *vport_name = NULL;
	uint16_t port_no = 0;
	uint32_t old_upcall_pid, new_upcall_pid;
	uint32_t old_type, new_type;
	int error;
	
	/* Get OVS header (after netlink header + generic netlink header) */
	ovs_hdr = (struct ovs_header *)((char *)hdr + NLMSG_HDRLEN + GENL_HDRLEN);
	
	/* Parse vport attributes */
	error = ovs_vport_parse_attrs(attrs, hdr);
	if (error != 0) {
		printf("OVS: VPORT_CMD_SET: Failed to parse attributes\n");
		return error;
	}
	
	/* Find datapath */
	mtx_lock(&ovs_datapath_list_lock);
	dp = ovs_dp_find_by_ifindex(ovs_hdr->dp_ifindex);
	if (dp == NULL) {
		mtx_unlock(&ovs_datapath_list_lock);
		printf("OVS: VPORT_CMD_SET: Datapath with ifindex=%d not found\n",
		       ovs_hdr->dp_ifindex);
		return ENODEV;
	}
	
	mtx_lock(&dp->lock);
	
	/* Look up vport by name or port_no */
	if (attrs[OVS_VPORT_ATTR_NAME] != NULL) {
		vport_name = ovs_get_attr_string(attrs[OVS_VPORT_ATTR_NAME]);
		vport = ovs_vport_find_by_name(dp, vport_name);
	} else if (attrs[OVS_VPORT_ATTR_PORT_NO] != NULL) {
		port_no = (uint16_t)ovs_get_attr_uint32(attrs[OVS_VPORT_ATTR_PORT_NO]);
		vport = ovs_vport_find_by_port_no(dp, port_no);
	}
	
	if (vport == NULL) {
		mtx_unlock(&dp->lock);
		mtx_unlock(&ovs_datapath_list_lock);
		printf("OVS: VPORT_CMD_SET: Vport not found\n");
		return ENOENT;
	}
	
	/* Update vport attributes */
	
	/* Update UPCALL_PID if provided */
	if (attrs[OVS_VPORT_ATTR_UPCALL_PID] != NULL) {
		old_upcall_pid = vport->upcall_pid;
		new_upcall_pid = ovs_get_attr_uint32(attrs[OVS_VPORT_ATTR_UPCALL_PID]);
		vport->upcall_pid = new_upcall_pid;
		
		printf("OVS: Vport '%s': Updated upcall_pid %u -> %u\n",
		       vport->name, old_upcall_pid, new_upcall_pid);
	}
	
	/* Update TYPE if provided (though typically shouldn't change) */
	if (attrs[OVS_VPORT_ATTR_TYPE] != NULL) {
		old_type = vport->vport_type;
		new_type = ovs_get_attr_uint32(attrs[OVS_VPORT_ATTR_TYPE]);
		
		/* Validate type change */
		if (old_type != new_type) {
			printf("OVS: Vport '%s': Type change not supported (%u -> %u)\n",
			       vport->name, old_type, new_type);
			/* For now, just log warning but don't fail */
		}
	}
	
	/* OPTIONS attribute would be handled here for tunnel vports */
	if (attrs[OVS_VPORT_ATTR_OPTIONS] != NULL) {
		printf("OVS: Vport '%s': OPTIONS update not yet implemented\n", vport->name);
	}
	
	/* Build reply with updated vport info */
	error = ovs_vport_build_reply(nw, hdr, vport, OVS_VPORT_CMD_SET);
	
	mtx_unlock(&dp->lock);
	mtx_unlock(&ovs_datapath_list_lock);
	
	if (error != 0) {
		printf("OVS: VPORT_CMD_SET: Failed to build reply\n");
	}
	
	return error;
}

/*
 * ============================================================================
 * FLOW COMMAND HANDLERS
 * ============================================================================
 */

static int
ovs_flow_cmd_new(struct nlmsghdr *hdr, struct nl_pstate *npt)
{
	printf("OVS: FLOW_CMD_NEW called (install flow)\n");
	
	/* TODO:
	 * 1. Parse flow key and actions
	 * 2. Insert into flow table
	 * 3. Send reply
	 */
	
	return (0);
}

static int
ovs_flow_cmd_del(struct nlmsghdr *hdr, struct nl_pstate *npt)
{
	printf("OVS: FLOW_CMD_DEL called (delete flow)\n");
	return (0);
}

static int
ovs_flow_cmd_get(struct nlmsghdr *hdr, struct nl_pstate *npt)
{
	printf("OVS: FLOW_CMD_GET called (get flow info)\n");
	return (0);
}

static int
ovs_flow_cmd_set(struct nlmsghdr *hdr, struct nl_pstate *npt)
{
	printf("OVS: FLOW_CMD_SET called (modify flow)\n");
	return (0);
}

/*
 * ============================================================================
 * PACKET COMMAND HANDLERS
 * ============================================================================
 */

static int
ovs_packet_cmd_execute(struct nlmsghdr *hdr, struct nl_pstate *npt)
{
	printf("OVS: PACKET_CMD_EXECUTE called (execute actions on packet)\n");
	
	/* TODO:
	 * 1. Parse packet data and actions
	 * 2. Execute actions (output, modify, etc.)
	 * 3. Send reply if needed
	 */
	
	return (0);
}

/*
 * ============================================================================
 * COMMAND REGISTRATION TABLES
 * ============================================================================
 */

/* Datapath commands */
static const struct genl_cmd ovs_datapath_cmds[] = {
	{
		.cmd_num = OVS_DP_CMD_NEW,
		.cmd_name = "DP_NEW",
		.cmd_cb = ovs_dp_cmd_new,
		.cmd_flags = GENL_CMD_CAP_DO,
	},
	{
		.cmd_num = OVS_DP_CMD_DEL,
		.cmd_name = "DP_DEL",
		.cmd_cb = ovs_dp_cmd_del,
		.cmd_flags = GENL_CMD_CAP_DO,
	},
	{
		.cmd_num = OVS_DP_CMD_GET,
		.cmd_name = "DP_GET",
		.cmd_cb = ovs_dp_cmd_get,
		.cmd_flags = GENL_CMD_CAP_DO | GENL_CMD_CAP_DUMP,
	},
	{
		.cmd_num = OVS_DP_CMD_SET,
		.cmd_name = "DP_SET",
		.cmd_cb = ovs_dp_cmd_set,
		.cmd_flags = GENL_CMD_CAP_DO,
	},
};

/* Vport commands */
static const struct genl_cmd ovs_vport_cmds[] = {
	{
		.cmd_num = OVS_VPORT_CMD_NEW,
		.cmd_name = "VPORT_NEW",
		.cmd_cb = ovs_vport_cmd_new,
		.cmd_flags = GENL_CMD_CAP_DO,
	},
	{
		.cmd_num = OVS_VPORT_CMD_DEL,
		.cmd_name = "VPORT_DEL",
		.cmd_cb = ovs_vport_cmd_del,
		.cmd_flags = GENL_CMD_CAP_DO,
	},
	{
		.cmd_num = OVS_VPORT_CMD_GET,
		.cmd_name = "VPORT_GET",
		.cmd_cb = ovs_vport_cmd_get,
		.cmd_flags = GENL_CMD_CAP_DO | GENL_CMD_CAP_DUMP,
	},
	{
		.cmd_num = OVS_VPORT_CMD_SET,
		.cmd_name = "VPORT_SET",
		.cmd_cb = ovs_vport_cmd_set,
		.cmd_flags = GENL_CMD_CAP_DO,
	},
};

/* Flow commands */
static const struct genl_cmd ovs_flow_cmds[] = {
	{
		.cmd_num = OVS_FLOW_CMD_NEW,
		.cmd_name = "FLOW_NEW",
		.cmd_cb = ovs_flow_cmd_new,
		.cmd_flags = GENL_CMD_CAP_DO,
	},
	{
		.cmd_num = OVS_FLOW_CMD_DEL,
		.cmd_name = "FLOW_DEL",
		.cmd_cb = ovs_flow_cmd_del,
		.cmd_flags = GENL_CMD_CAP_DO,
	},
	{
		.cmd_num = OVS_FLOW_CMD_GET,
		.cmd_name = "FLOW_GET",
		.cmd_cb = ovs_flow_cmd_get,
		.cmd_flags = GENL_CMD_CAP_DO | GENL_CMD_CAP_DUMP,
	},
	{
		.cmd_num = OVS_FLOW_CMD_SET,
		.cmd_name = "FLOW_SET",
		.cmd_cb = ovs_flow_cmd_set,
		.cmd_flags = GENL_CMD_CAP_DO,
	},
};

/* Packet commands */
static const struct genl_cmd ovs_packet_cmds[] = {
	{
		.cmd_num = OVS_PACKET_CMD_EXECUTE,
		.cmd_name = "PACKET_EXECUTE",
		.cmd_cb = ovs_packet_cmd_execute,
		.cmd_flags = GENL_CMD_CAP_DO,
	},
};

/*
 * ============================================================================
 * MODULE LOAD/UNLOAD
 * ============================================================================
 */

static int
ovs_datapath_load(void)
{
	printf("========================================\n");
	printf("OVS: Loading datapath module...\n");
	printf("========================================\n");

	/* Initialize global datapath list */
	LIST_INIT(&ovs_datapath_list);
	ovs_next_dp_ifindex = 1;
	printf("OVS: Initialized datapath list\n");

	/* Register datapath family */
	printf("OVS: Registering family '%s'...\n", OVS_DATAPATH_FAMILY);
	ovs_datapath_family_id = genl_register_family(OVS_DATAPATH_FAMILY, 0,  /* No OVS header for datapath commands */
	    OVS_DATAPATH_VERSION, 0);
	if (ovs_datapath_family_id == 0) {
		printf("OVS: Failed to register datapath family\n");
		return (EINVAL);
	}
	printf("OVS:   -> Family ID: %u\n", ovs_datapath_family_id);

	/* Register datapath commands */
	if (!genl_register_cmds(OVS_DATAPATH_FAMILY, ovs_datapath_cmds,
	    nitems(ovs_datapath_cmds))) {
		printf("OVS: Failed to register datapath commands\n");
		genl_unregister_family(OVS_DATAPATH_FAMILY);
		return (EINVAL);
	}
	printf("OVS:   -> Registered %zu commands\n", nitems(ovs_datapath_cmds));

	/* Register vport family */
	printf("OVS: Registering family '%s'...\n", OVS_VPORT_FAMILY);
	ovs_vport_family_id = genl_register_family(OVS_VPORT_FAMILY,
	    sizeof(struct ovs_header),  /* Specify OVS header size */
	    OVS_VPORT_VERSION, 0);
	if (ovs_vport_family_id == 0) {
		printf("OVS: Failed to register vport family\n");
		genl_unregister_family(OVS_DATAPATH_FAMILY);
		return (EINVAL);
	}
	printf("OVS:   -> Family ID: %u\n", ovs_vport_family_id);

	/* Register vport commands */
	printf("OVS: DEBUG - About to register vport commands\n");
	printf("OVS: DEBUG - ovs_vport_cmd_new function pointer = %p\n", ovs_vport_cmd_new);
	if (!genl_register_cmds(OVS_VPORT_FAMILY, ovs_vport_cmds,
	    nitems(ovs_vport_cmds))) {
		printf("OVS: Failed to register vport commands\n");
		genl_unregister_family(OVS_VPORT_FAMILY);
		genl_unregister_family(OVS_DATAPATH_FAMILY);
		return (EINVAL);
	}
	printf("OVS:   -> Registered %zu commands\n", nitems(ovs_vport_cmds));

	/* Register flow family */
	printf("OVS: Registering family '%s'...\n", OVS_FLOW_FAMILY);
	ovs_flow_family_id = genl_register_family(OVS_FLOW_FAMILY,
	    0,  /* Temporarily disable custom header */
	    OVS_FLOW_VERSION, 0);
	if (ovs_flow_family_id == 0) {
		printf("OVS: Failed to register flow family\n");
		genl_unregister_family(OVS_VPORT_FAMILY);
		genl_unregister_family(OVS_DATAPATH_FAMILY);
		return (EINVAL);
	}
	printf("OVS:   -> Family ID: %u\n", ovs_flow_family_id);

	/* Register flow commands */
	if (!genl_register_cmds(OVS_FLOW_FAMILY, ovs_flow_cmds,
	    nitems(ovs_flow_cmds))) {
		printf("OVS: Failed to register flow commands\n");
		genl_unregister_family(OVS_FLOW_FAMILY);
		genl_unregister_family(OVS_VPORT_FAMILY);
		genl_unregister_family(OVS_DATAPATH_FAMILY);
		return (EINVAL);
	}
	printf("OVS:   -> Registered %zu commands\n", nitems(ovs_flow_cmds));

	/* Register packet family */
	printf("OVS: Registering family '%s'...\n", OVS_PACKET_FAMILY);
	ovs_packet_family_id = genl_register_family(OVS_PACKET_FAMILY,
	    0,  /* Temporarily disable custom header */
	    OVS_PACKET_VERSION, 0);
	if (ovs_packet_family_id == 0) {
		printf("OVS: Failed to register packet family\n");
		genl_unregister_family(OVS_FLOW_FAMILY);
		genl_unregister_family(OVS_VPORT_FAMILY);
		genl_unregister_family(OVS_DATAPATH_FAMILY);
		return (EINVAL);
	}
	printf("OVS:   -> Family ID: %u\n", ovs_packet_family_id);

	/* Register packet commands */
	if (!genl_register_cmds(OVS_PACKET_FAMILY, ovs_packet_cmds,
	    nitems(ovs_packet_cmds))) {
		printf("OVS: Failed to register packet commands\n");
		genl_unregister_family(OVS_PACKET_FAMILY);
		genl_unregister_family(OVS_FLOW_FAMILY);
		genl_unregister_family(OVS_VPORT_FAMILY);
		genl_unregister_family(OVS_DATAPATH_FAMILY);
		return (EINVAL);
	}
	printf("OVS:   -> Registered %zu commands\n", nitems(ovs_packet_cmds));

	printf("========================================\n");
	printf("OVS: Datapath module loaded successfully!\n");
	printf("  Families registered:\n");
	printf("    - %s (ID %u, %zu commands)\n", 
	    OVS_DATAPATH_FAMILY, ovs_datapath_family_id, nitems(ovs_datapath_cmds));
	printf("    - %s (ID %u, %zu commands)\n",
	    OVS_VPORT_FAMILY, ovs_vport_family_id, nitems(ovs_vport_cmds));
	printf("    - %s (ID %u, %zu commands)\n",
	    OVS_FLOW_FAMILY, ovs_flow_family_id, nitems(ovs_flow_cmds));
	printf("    - %s (ID %u, %zu commands)\n",
	    OVS_PACKET_FAMILY, ovs_packet_family_id, nitems(ovs_packet_cmds));
	printf("========================================\n");

	return (0);
}

static int
ovs_datapath_unload(void)
{
	struct ovs_datapath *dp, *dp_next;
	struct ovs_vport *vport, *vport_tmp;
	
	printf("OVS: Unloading datapath module...\n");

	/* Clean up all active datapaths */
	mtx_lock(&ovs_datapath_list_lock);
	LIST_FOREACH_SAFE(dp, &ovs_datapath_list, list, dp_next) {
		printf("OVS: Cleaning up datapath '%s'\n", dp->name);
		
		/* Clean up all vports in this datapath */
		LIST_FOREACH_SAFE(vport, &dp->vports, dp_list, vport_tmp) {
			printf("OVS:   Cleaning up vport '%s' (port_no=%u)\n", 
			       vport->name, vport->port_no);
			
			LIST_REMOVE(vport, dp_list);
			
			/* Type-specific cleanup */
			if (vport->vport_type == OVS_VPORT_TYPE_INTERNAL && vport->ifp != NULL) {
				/* TODO: Free internal interface using if_free() */
			}
			
			free(vport, M_DEVBUF);
		}
		
		LIST_REMOVE(dp, list);
		mtx_destroy(&dp->lock);
		free(dp, M_DEVBUF);
	}
	mtx_unlock(&ovs_datapath_list_lock);
	
	printf("OVS: All datapaths cleaned up\n");

	/* Unregister all families */
	printf("OVS: Unregistering packet family...\n");
	genl_unregister_family(OVS_PACKET_FAMILY);

	printf("OVS: Unregistering flow family...\n");
	genl_unregister_family(OVS_FLOW_FAMILY);

	printf("OVS: Unregistering vport family...\n");
	genl_unregister_family(OVS_VPORT_FAMILY);

	printf("OVS: Unregistering datapath family...\n");
	genl_unregister_family(OVS_DATAPATH_FAMILY);

	printf("OVS: Datapath module unloaded\n");

	return (0);
}

/*
 * Module event handler
 */
static int
ovs_datapath_loader(struct module *mod, int event, void *arg)
{
	int error = 0;

	switch (event) {
	case MOD_LOAD:
		error = ovs_datapath_load();
		break;
	case MOD_UNLOAD:
		error = ovs_datapath_unload();
		break;
	default:
		error = EOPNOTSUPP;
		break;
	}

	return (error);
}

/*
 * Module declaration
 */
static moduledata_t ovs_datapath_mod = {
	"ovs_datapath",
	ovs_datapath_loader,
	NULL
};

DECLARE_MODULE(ovs_datapath, ovs_datapath_mod, SI_SUB_PSEUDO, SI_ORDER_ANY);
MODULE_VERSION(ovs_datapath, 1);
MODULE_DEPEND(ovs_datapath, netlink, 1, 1, 1);
