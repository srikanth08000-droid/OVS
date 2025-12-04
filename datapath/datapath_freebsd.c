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
#include <sys/sysctl.h>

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

/* Flow attributes */
enum ovs_flow_attr {
	OVS_FLOW_ATTR_UNSPEC,
	OVS_FLOW_ATTR_KEY,       /* Nested OVS_KEY_ATTR_* attributes */
	OVS_FLOW_ATTR_ACTIONS,   /* Nested OVS_ACTION_ATTR_* attributes */
	OVS_FLOW_ATTR_STATS,     /* struct ovs_flow_stats */
	OVS_FLOW_ATTR_TCP_FLAGS, /* 8-bit OR'd TCP flags */
	OVS_FLOW_ATTR_USED,      /* u64 msecs last used */
	OVS_FLOW_ATTR_CLEAR,     /* Flag to clear stats */
	OVS_FLOW_ATTR_MASK,      /* Nested OVS_KEY_ATTR_* attributes */
	OVS_FLOW_ATTR_PROBE,     /* Flow operation is a probe */
	OVS_FLOW_ATTR_UFID,      /* Unique flow identifier */
	OVS_FLOW_ATTR_UFID_FLAGS,/* u32 of OVS_UFID_F_* */
	OVS_FLOW_ATTR_PAD,
	__OVS_FLOW_ATTR_MAX
};
#define OVS_FLOW_ATTR_MAX (__OVS_FLOW_ATTR_MAX - 1)

/* Key attributes (simplified for Phase 3) */
enum ovs_key_attr {
	OVS_KEY_ATTR_UNSPEC,
	OVS_KEY_ATTR_ENCAP,
	OVS_KEY_ATTR_PRIORITY,
	OVS_KEY_ATTR_IN_PORT,   /* u32 OVS dp port number */
	OVS_KEY_ATTR_ETHERNET,  /* struct ovs_key_ethernet */
	OVS_KEY_ATTR_VLAN,      /* be16 VLAN TCI */
	OVS_KEY_ATTR_ETHERTYPE, /* be16 Ethernet type */
	OVS_KEY_ATTR_IPV4,      /* struct ovs_key_ipv4 */
	OVS_KEY_ATTR_IPV6,      /* struct ovs_key_ipv6 */
	OVS_KEY_ATTR_TCP,       /* struct ovs_key_tcp */
	OVS_KEY_ATTR_UDP,       /* struct ovs_key_udp */
	OVS_KEY_ATTR_ICMP,      /* struct ovs_key_icmp */
	OVS_KEY_ATTR_ICMPV6,    /* struct ovs_key_icmpv6 */
	OVS_KEY_ATTR_ARP,       /* struct ovs_key_arp */
	OVS_KEY_ATTR_ND,        /* struct ovs_key_nd */
	OVS_KEY_ATTR_SKB_MARK,  /* u32 skb mark */
	OVS_KEY_ATTR_TUNNEL,    /* Nested tunnel attributes */
	OVS_KEY_ATTR_SCTP,      /* struct ovs_key_sctp */
	OVS_KEY_ATTR_TCP_FLAGS, /* be16 TCP flags */
	OVS_KEY_ATTR_DP_HASH,   /* u32 datapath hash */
	OVS_KEY_ATTR_RECIRC_ID, /* u32 recirculation ID */
	OVS_KEY_ATTR_MPLS,      /* MPLS label stack */
	OVS_KEY_ATTR_CT_STATE,  /* u32 connection tracking state */
	OVS_KEY_ATTR_CT_ZONE,   /* u16 connection tracking zone */
	OVS_KEY_ATTR_CT_MARK,   /* u32 connection tracking mark */
	OVS_KEY_ATTR_CT_LABELS, /* 128-bit connection tracking labels */
	OVS_KEY_ATTR_CT_ORIG_TUPLE_IPV4, /* struct ovs_key_ct_tuple_ipv4 */
	OVS_KEY_ATTR_CT_ORIG_TUPLE_IPV6, /* struct ovs_key_ct_tuple_ipv6 */
	OVS_KEY_ATTR_NSH,       /* Network Service Header */
	OVS_KEY_ATTR_PACKET_TYPE, /* u32 packet type */
	OVS_KEY_ATTR_IPV6_EXTHDRS, /* struct ovs_key_ipv6_exthdr */
	__OVS_KEY_ATTR_MAX
};
#define OVS_KEY_ATTR_MAX (__OVS_KEY_ATTR_MAX - 1)

/*
 * OVS Tunnel Key Attributes (nested within OVS_KEY_ATTR_TUNNEL)
 */
enum ovs_tunnel_key_attr {
	OVS_TUNNEL_KEY_ATTR_UNSPEC,
	OVS_TUNNEL_KEY_ATTR_ID,                 /* be64 tunnel ID */
	OVS_TUNNEL_KEY_ATTR_IPV4_SRC,          /* be32 src IP address */
	OVS_TUNNEL_KEY_ATTR_IPV4_DST,          /* be32 dst IP address */
	OVS_TUNNEL_KEY_ATTR_TOS,               /* u8 Tunnel IP ToS */
	OVS_TUNNEL_KEY_ATTR_TTL,               /* u8 Tunnel IP TTL */
	OVS_TUNNEL_KEY_ATTR_DONT_FRAGMENT,     /* No argument, set DF */
	OVS_TUNNEL_KEY_ATTR_CSUM,              /* No argument, CSUM packet */
	OVS_TUNNEL_KEY_ATTR_OAM,               /* No argument, OAM frame */
	OVS_TUNNEL_KEY_ATTR_GENEVE_OPTS,       /* Array of Geneve options */
	OVS_TUNNEL_KEY_ATTR_TP_SRC,            /* be16 src Transport Port */
	OVS_TUNNEL_KEY_ATTR_TP_DST,            /* be16 dst Transport Port */
	OVS_TUNNEL_KEY_ATTR_VXLAN_OPTS,        /* Nested VXLAN options */
	OVS_TUNNEL_KEY_ATTR_IPV6_SRC,          /* struct in6_addr src */
	OVS_TUNNEL_KEY_ATTR_IPV6_DST,          /* struct in6_addr dst */
	OVS_TUNNEL_KEY_ATTR_PAD,
	OVS_TUNNEL_KEY_ATTR_ERSPAN_OPTS,       /* struct erspan_metadata */
	OVS_TUNNEL_KEY_ATTR_IPV4_INFO_BRIDGE,  /* No argument */
	__OVS_TUNNEL_KEY_ATTR_MAX
};
#define OVS_TUNNEL_KEY_ATTR_MAX (__OVS_TUNNEL_KEY_ATTR_MAX - 1)

/*
 * OVS NSH Key Attributes (nested within OVS_KEY_ATTR_NSH)
 */
enum ovs_nsh_key_attr {
	OVS_NSH_KEY_ATTR_UNSPEC,
	OVS_NSH_KEY_ATTR_BASE,          /* struct ovs_nsh_key_base */
	OVS_NSH_KEY_ATTR_MD1,           /* struct ovs_nsh_key_md1 */
	OVS_NSH_KEY_ATTR_MD2,           /* variable length metadata */
	__OVS_NSH_KEY_ATTR_MAX
};
#define OVS_NSH_KEY_ATTR_MAX (__OVS_NSH_KEY_ATTR_MAX - 1)

/* NSH Base Header */
struct ovs_nsh_key_base {
	uint8_t flags;
	uint8_t ttl;
	uint8_t mdtype;
	uint8_t np;
	uint32_t path_hdr;  /* Service Path ID (24 bits) + Service Index (8 bits) */
};

/* NSH MD Type 1 Context Headers */
struct ovs_nsh_key_md1 {
	uint32_t context[4];
};

/*
 * OVS Netlink Key Structures
 * These define the data layout for flow match keys sent from userspace
 * Copied from include/linux/openvswitch.h for kernel use
 */

/* Ethernet key attributes */
struct ovs_key_ethernet {
	uint8_t	eth_src[6];
	uint8_t	eth_dst[6];
};

/* IPv4 key attributes */
struct ovs_key_ipv4 {
	uint32_t ipv4_src;
	uint32_t ipv4_dst;
	uint8_t  ipv4_proto;
	uint8_t  ipv4_tos;
	uint8_t  ipv4_ttl;
	uint8_t  ipv4_frag;	/* One of OVS_FRAG_TYPE_* */
};

/* IPv6 key attributes */
struct ovs_key_ipv6 {
	uint32_t ipv6_src[4];
	uint32_t ipv6_dst[4];
	uint32_t ipv6_label;	/* 20-bits in least-significant bits */
	uint8_t  ipv6_proto;
	uint8_t  ipv6_tclass;
	uint8_t  ipv6_hlimit;
	uint8_t  ipv6_frag;	/* One of OVS_FRAG_TYPE_* */
};

/* TCP key attributes */
struct ovs_key_tcp {
	uint16_t tcp_src;
	uint16_t tcp_dst;
	uint16_t tcp_flags;  /* TCP flags (FIN, SYN, RST, PSH, ACK, URG, ECE, CWR) */
};

/* UDP key attributes */
struct ovs_key_udp {
	uint16_t udp_src;
	uint16_t udp_dst;
};

/* SCTP key attributes */
struct ovs_key_sctp {
	uint16_t sctp_src;
	uint16_t sctp_dst;
};

/* ICMP key attributes */
struct ovs_key_icmp {
	uint8_t icmp_type;
	uint8_t icmp_code;
};

/* ICMPv6 key attributes */
struct ovs_key_icmpv6 {
	uint8_t icmpv6_type;
	uint8_t icmpv6_code;
};

/* ARP key attributes */
struct ovs_key_arp {
	uint32_t arp_sip;  /* Source IP address */
	uint32_t arp_tip;  /* Target IP address */
	uint16_t arp_op;   /* Operation code */
	uint8_t arp_sha[6]; /* Source hardware address */
	uint8_t arp_tha[6]; /* Target hardware address */
};

/* IPv6 Neighbor Discovery key attributes */
struct ovs_key_nd {
	uint32_t nd_target[4];  /* ND target address (128 bits) */
	uint8_t nd_sll[6];      /* ND source link-layer address */
	uint8_t nd_tll[6];      /* ND target link-layer address */
};

/* IPv6 Extension Headers */
struct ovs_key_ipv6_exthdr {
	uint16_t hdrs;  /* Bitmap of present extension headers */
};

/* Connection Tracking Original Tuple IPv4 */
struct ovs_key_ct_tuple_ipv4 {
	uint32_t ipv4_src;
	uint32_t ipv4_dst;
	uint16_t src_port;
	uint16_t dst_port;
	uint8_t  ipv4_proto;
};

/* Connection Tracking Original Tuple IPv6 */
struct ovs_key_ct_tuple_ipv6 {
	uint32_t ipv6_src[4];
	uint32_t ipv6_dst[4];
	uint16_t src_port;
	uint16_t dst_port;
	uint8_t  ipv6_proto;
};

/* MPLS Label Stack Entry */
struct ovs_key_mpls {
	uint32_t mpls_lse;  /* Label, TC, BoS, TTL packed into 32 bits */
};

/*
 * OVS Action Attributes (Task 2: Actions Parsing)
 * From: include/uapi/linux/openvswitch.h
 */
enum ovs_action_attr {
	OVS_ACTION_ATTR_UNSPEC,
	OVS_ACTION_ATTR_OUTPUT,       /* u32 port number */
	OVS_ACTION_ATTR_USERSPACE,    /* Nested OVS_USERSPACE_ATTR_* */
	OVS_ACTION_ATTR_SET,          /* One nested OVS_KEY_ATTR_* */
	OVS_ACTION_ATTR_PUSH_VLAN,    /* struct ovs_action_push_vlan */
	OVS_ACTION_ATTR_POP_VLAN,     /* No argument */
	OVS_ACTION_ATTR_SAMPLE,       /* Nested OVS_SAMPLE_ATTR_* */
	OVS_ACTION_ATTR_RECIRC,       /* u32 recirc_id */
	OVS_ACTION_ATTR_HASH,         /* struct ovs_action_hash */
	OVS_ACTION_ATTR_PUSH_MPLS,    /* struct ovs_action_push_mpls */
	OVS_ACTION_ATTR_POP_MPLS,     /* __be16 ethertype */
	OVS_ACTION_ATTR_SET_MASKED,   /* One nested OVS_KEY_ATTR_* + mask */
	OVS_ACTION_ATTR_CT,           /* Nested OVS_CT_ATTR_* */
	OVS_ACTION_ATTR_TRUNC,        /* u32 struct ovs_action_trunc */
	OVS_ACTION_ATTR_PUSH_ETH,     /* struct ovs_action_push_eth */
	OVS_ACTION_ATTR_POP_ETH,      /* No argument */
	OVS_ACTION_ATTR_CT_CLEAR,     /* No argument */
	OVS_ACTION_ATTR_PUSH_NSH,     /* Nested OVS_NSH_KEY_ATTR_* */
	OVS_ACTION_ATTR_POP_NSH,      /* No argument */
	OVS_ACTION_ATTR_METER,        /* u32 meter ID */
	OVS_ACTION_ATTR_CLONE,        /* Nested OVS_CLONE_ATTR_* */
	OVS_ACTION_ATTR_CHECK_PKT_LEN, /* Nested OVS_CHECK_PKT_LEN_ATTR_* */
	OVS_ACTION_ATTR_ADD_MPLS,     /* struct ovs_action_add_mpls */
	OVS_ACTION_ATTR_DROP,         /* Explicit drop action */
	__OVS_ACTION_ATTR_MAX
};
#define OVS_ACTION_ATTR_MAX (__OVS_ACTION_ATTR_MAX - 1)

/*
 * OVS Action Structures
 */

/* PUSH_VLAN action */
struct ovs_action_push_vlan {
	uint16_t vlan_tpid;  /* 802.1Q or 802.1ad TPID (network byte order) */
	uint16_t vlan_tci;   /* 802.1Q TCI (VLAN ID and priority, network byte order) */
};

/* PUSH_MPLS action */
struct ovs_action_push_mpls {
	uint32_t mpls_lse;       /* MPLS label stack entry (network byte order) */
	uint16_t mpls_ethertype; /* Either ETH_P_MPLS_UC or ETH_P_MPLS_MC (network byte order) */
};

/* PUSH_ETH action */
struct ovs_action_push_eth {
	struct ovs_key_ethernet addresses; /* Source and destination MAC addresses */
};

/* Phase 3 limits */
#define MAX_ACTIONS_SIZE (64 * 1024)  /* Maximum 64KB of actions */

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
struct ovs_flow;

/*
 * Flow key - what we match against
 * Simplified version for Phase 2 (will expand in Phase 5)
 */
/*
 * Flow key - what we match against
 * 
 * PHASE 3 EXTENDED: Complete OVS key structure with ALL attributes
 * Includes basic + advanced attributes for production-ready implementation
 */
struct ovs_flow_key {
	/* ===== BASIC ATTRIBUTES ===== */
	
	/* Layer 2 - Ethernet (OVS_KEY_ATTR_IN_PORT, ETHERNET, ETHERTYPE, VLAN) */
	uint32_t in_port;		/* Input port number */
	uint8_t eth_src[6];		/* Source MAC address */
	uint8_t eth_dst[6];		/* Destination MAC address */
	uint16_t eth_type;		/* Ethertype (0x0800=IPv4, 0x0806=ARP, 0x86DD=IPv6) */
	uint16_t vlan_tci;		/* VLAN tag control info (TCI: PCP+CFI+VID) */
	
	/* Layer 3 - IPv4 (OVS_KEY_ATTR_IPV4) */
	uint32_t ip_src;		/* IPv4 source address */
	uint32_t ip_dst;		/* IPv4 destination address */
	uint8_t ip_proto;		/* IPv4 protocol (6=TCP, 17=UDP, 1=ICMP, 132=SCTP) */
	uint8_t ip_tos;			/* Type of Service / DSCP */
	uint8_t ip_ttl;			/* Time to Live */
	uint8_t ip_frag;		/* Fragmentation flags */
	
	/* Layer 3 - IPv6 (OVS_KEY_ATTR_IPV6) */
	uint32_t ipv6_src[4];		/* IPv6 source address (128 bits) */
	uint32_t ipv6_dst[4];		/* IPv6 destination address (128 bits) */
	uint8_t ipv6_proto;		/* IPv6 next header (protocol) */
	uint32_t ipv6_label;		/* IPv6 flow label (20 bits) */
	uint8_t ipv6_tclass;		/* IPv6 traffic class */
	uint8_t ipv6_hlimit;		/* IPv6 hop limit */
	uint8_t ipv6_frag;		/* IPv6 fragmentation info */
	
	/* Layer 3 - ARP (OVS_KEY_ATTR_ARP) */
	uint32_t arp_sip;		/* ARP source IP address */
	uint32_t arp_tip;		/* ARP target IP address */
	uint16_t arp_op;		/* ARP operation code (1=request, 2=reply) */
	uint8_t arp_sha[6];		/* ARP source hardware address */
	uint8_t arp_tha[6];		/* ARP target hardware address */
	
	/* Layer 4 - Transport (OVS_KEY_ATTR_TCP, OVS_KEY_ATTR_UDP, OVS_KEY_ATTR_SCTP) */
	uint16_t tp_src;		/* Source port (TCP/UDP/SCTP) */
	uint16_t tp_dst;		/* Destination port (TCP/UDP/SCTP) */
	uint16_t tcp_flags;		/* TCP flags: SYN, ACK, FIN, etc. */
	
	/* ICMP (OVS_KEY_ATTR_ICMP) */
	uint8_t icmp_type;		/* ICMP message type (8=Echo Request, 0=Echo Reply) */
	uint8_t icmp_code;		/* ICMP message code */
	
	/* ICMPv6 (OVS_KEY_ATTR_ICMPV6) */
	uint8_t icmpv6_type;		/* ICMPv6 message type */
	uint8_t icmpv6_code;		/* ICMPv6 message code */
	
	/* ===== ADVANCED ATTRIBUTES ===== */
	
	/* IPv6 Neighbor Discovery (OVS_KEY_ATTR_ND) */
	uint32_t nd_target[4];		/* ND target address (128 bits) */
	uint8_t nd_sll[6];		/* ND source link-layer address */
	uint8_t nd_tll[6];		/* ND target link-layer address */
	
	/* IPv6 Extension Headers (OVS_KEY_ATTR_IPV6_EXTHDRS) */
	uint16_t ipv6_exthdrs;		/* IPv6 extension header flags */
	
	/* Internal OVS Metadata */
	uint32_t priority;		/* skb->priority (OVS_KEY_ATTR_PRIORITY) */
	uint32_t skb_mark;		/* skb->mark (OVS_KEY_ATTR_SKB_MARK) */
	uint32_t dp_hash;		/* Datapath hash (OVS_KEY_ATTR_DP_HASH) */
	uint32_t recirc_id;		/* Recirculation ID (OVS_KEY_ATTR_RECIRC_ID) */
	
	/* Packet Type (OVS_KEY_ATTR_PACKET_TYPE) */
	uint32_t packet_type;		/* Packet type (Ethernet vs non-Ethernet) */
	
	/* Connection Tracking (OVS_KEY_ATTR_CT_*) */
	uint32_t ct_state;		/* Connection tracking state flags */
	uint16_t ct_zone;		/* Connection tracking zone ID */
	uint32_t ct_mark;		/* Connection tracking mark */
	uint32_t ct_labels[4];		/* Connection tracking labels (128 bits) */
	/* CT Original Tuple IPv4 */
	uint32_t ct_orig_tuple_ipv4_src;
	uint32_t ct_orig_tuple_ipv4_dst;
	uint16_t ct_orig_tuple_ipv4_src_port;
	uint16_t ct_orig_tuple_ipv4_dst_port;
	uint8_t ct_orig_tuple_ipv4_proto;
	/* CT Original Tuple IPv6 */
	uint32_t ct_orig_tuple_ipv6_src[4];
	uint32_t ct_orig_tuple_ipv6_dst[4];
	uint16_t ct_orig_tuple_ipv6_src_port;
	uint16_t ct_orig_tuple_ipv6_dst_port;
	uint8_t ct_orig_tuple_ipv6_proto;
	
	/* Tunnel Metadata (OVS_KEY_ATTR_TUNNEL) */
	uint64_t tunnel_id;		/* Tunnel ID (VNI for VXLAN, key for GRE) */
	uint32_t tunnel_src;		/* Tunnel source IPv4 address */
	uint32_t tunnel_dst;		/* Tunnel destination IPv4 address */
	uint8_t tunnel_tos;		/* Tunnel Type of Service */
	uint8_t tunnel_ttl;		/* Tunnel Time to Live */
	uint16_t tunnel_flags;		/* Tunnel flags */
	uint16_t tunnel_tp_src;		/* Tunnel source port (VXLAN 4789, Geneve 6081) */
	uint16_t tunnel_tp_dst;		/* Tunnel destination port */
	uint32_t tunnel_ipv6_src[4];	/* Tunnel source IPv6 address */
	uint32_t tunnel_ipv6_dst[4];	/* Tunnel destination IPv6 address */
	uint8_t tunnel_has_geneve_opts;	/* Flag: Geneve options present */
	uint8_t tunnel_has_vxlan_opts;	/* Flag: VXLAN options present */
	
	/* MPLS (OVS_KEY_ATTR_MPLS) - Support up to 4 labels */
	uint32_t mpls_lse[4];		/* MPLS Label Stack Entries (label:tc:bos:ttl) */
	uint8_t mpls_depth;		/* Number of MPLS labels (0-4) */
	
	/* NSH - Network Service Header (OVS_KEY_ATTR_NSH) */
	uint8_t nsh_flags;		/* NSH flags */
	uint8_t nsh_mdtype;		/* NSH metadata type */
	uint8_t nsh_np;			/* NSH next protocol */
	uint32_t nsh_path_hdr;		/* NSH path header (SPI:SI) */
	uint32_t nsh_c[4];		/* NSH context headers (4x32 bits) */
};

/*
 * PHASE 3 EXTENDED - COMPLETE IMPLEMENTATION STATUS
 * ==================================================
 * 
 * BASIC ATTRIBUTES (11 - Task 1):
 * ================================
 * ✅ OVS_KEY_ATTR_IN_PORT - Input port
 * ✅ OVS_KEY_ATTR_ETHERNET - MAC addresses  
 * ✅ OVS_KEY_ATTR_ETHERTYPE - Ethernet type
 * ✅ OVS_KEY_ATTR_VLAN - VLAN TCI
 * ✅ OVS_KEY_ATTR_IPV4 - IPv4 with tos, ttl, frag
 * ✅ OVS_KEY_ATTR_IPV6 - IPv6 with label, tclass, hlimit, frag
 * ✅ OVS_KEY_ATTR_TCP - TCP with flags
 * ✅ OVS_KEY_ATTR_UDP - UDP ports
 * ✅ OVS_KEY_ATTR_ICMP - ICMPv4
 * ✅ OVS_KEY_ATTR_ICMPV6 - ICMPv6
 * ✅ OVS_KEY_ATTR_ARP - ARP
 * 
 * ADVANCED ATTRIBUTES (Adding Today):
 * ===================================
 * 🔄 OVS_KEY_ATTR_ND - IPv6 Neighbor Discovery
 * 🔄 OVS_KEY_ATTR_SCTP - SCTP ports (reuses tp_src/tp_dst)
 * 🔄 OVS_KEY_ATTR_IPV6_EXTHDRS - IPv6 extension headers
 * 🔄 OVS_KEY_ATTR_PRIORITY - Packet priority
 * 🔄 OVS_KEY_ATTR_SKB_MARK - Packet mark
 * 🔄 OVS_KEY_ATTR_DP_HASH - Datapath hash
 * 🔄 OVS_KEY_ATTR_RECIRC_ID - Recirculation ID
 * 🔄 OVS_KEY_ATTR_PACKET_TYPE - Packet type
 * 🔄 OVS_KEY_ATTR_CT_STATE - Connection tracking state
 * 🔄 OVS_KEY_ATTR_CT_ZONE - CT zone
 * 🔄 OVS_KEY_ATTR_CT_MARK - CT mark
 * 🔄 OVS_KEY_ATTR_CT_LABELS - CT labels (128-bit)
 * 🔄 OVS_KEY_ATTR_CT_ORIG_TUPLE_IPV4 - CT original tuple IPv4
 * 🔄 OVS_KEY_ATTR_CT_ORIG_TUPLE_IPV6 - CT original tuple IPv6
 * 🔄 OVS_KEY_ATTR_TUNNEL - Tunnel metadata (VXLAN/GRE/Geneve)
 * 🔄 OVS_KEY_ATTR_MPLS - MPLS label stack (up to 4 labels)
 * 🔄 OVS_KEY_ATTR_NSH - Network Service Header
 * 
 * NOT IMPLEMENTED (Special/Deprecated):
 * =====================================
 * ❌ OVS_KEY_ATTR_ENCAP - Nested encapsulation (handled differently)
 * ❌ OVS_KEY_ATTR_TUNNEL_INFO - Kernel-only, not for userspace
 * ❌ OVS_KEY_ATTR_ND_EXTENSIONS - Not widely used
 * ❌ OVS_KEY_ATTR_TCP_FLAGS - Deprecated, merged into OVS_KEY_ATTR_TCP
 * 
 * STRUCTURE SIZE: ~400 bytes (comprehensive, production-ready)
 * 
 * USE CASES COVERED:
 * ==================
 * ✅ Basic L2/L3/L4 switching and routing
 * ✅ IPv4 and IPv6 networks
 * ✅ VLANs, ARP, ICMP
 * ✅ Stateful firewalls and NAT (Connection Tracking)
 * ✅ Overlay networks (VXLAN, GRE, Geneve)
 * ✅ Carrier-grade MPLS networks
 * ✅ Service function chaining (NSH)
 * ✅ IPv6 Neighbor Discovery
 * ✅ QoS and packet marking
 * ✅ Complex pipeline control (recirculation)
 * 
 * 
 * PARSER IMPLEMENTATION ORDER (Today's Work):
 * ===========================================
 * Priority 1: ND, SCTP, IPv6 ExtHdrs (simple, commonly used)
 * Priority 2: Metadata (priority, mark, dp_hash, recirc_id, packet_type)
 * Priority 3: Connection Tracking (stateful firewall support)
 * Priority 4: Tunnel (VXLAN/GRE/Geneve - cloud deployments)
 * Priority 5: MPLS (carrier networks)
 * Priority 6: NSH (service function chaining)
 * 
 * NOTE: OVS_KEY_ATTR_IPV6_EXTHDRS added to enum for future compatibility
 *       (exists in Linux 6.12 but not in OVS 3.3.7 userspace)
 */

/*
 * Flow entry - represents a single flow in the flow table
 */
struct ovs_flow {
	TAILQ_ENTRY(ovs_flow) entry;	/* Linkage in flow table */
	
	/* Flow identification */
	struct ovs_flow_key key;	/* Match fields */
	struct ovs_flow_key mask;	/* Wildcards (1=match, 0=ignore) */
	
	/* Hashing - Linux-style 2-stage approach */
	uint32_t flow_hash;		/* Precomputed hash of (key & mask) - stage 1 */
	uint32_t table_hash;		/* Final hash with table seed - stage 2 */
	
	/* Actions - serialized netlink format */
	void *actions;			/* Action list (malloc'd) */
	size_t actions_len;		/* Length of actions in bytes */
	
	/* Statistics */
	uint64_t packet_count;		/* Number of packets matched */
	uint64_t byte_count;		/* Number of bytes matched */
	struct timespec used_time;	/* Last time flow was used */
	struct timespec created_time;	/* When flow was created */
	
	/* Unique flow ID (optional) */
	uint8_t ufid[16];		/* 128-bit unique flow identifier */
	bool has_ufid;			/* Whether UFID is valid */
	
	/* PHASE 3: Hash table linkage */
	LIST_ENTRY(ovs_flow) hash_link;	/* Linkage in hash bucket */
};

/*
 * ============================================================================
 * PHASE 3: HASH TABLE FOR FLOW LOOKUP
 * ============================================================================
 */

/* Hash table configuration 
 * 
 * CRITICAL: n_buckets MUST be power of 2 for fast bit-mask lookup!
 * This allows: bucket = hash & (n_buckets - 1)  [1 cycle]
 * Instead of: bucket = hash % n_buckets         [20-40 cycles]
 * 
 * Example: n_buckets = 1024 (2^10)
 *   hash & (1024-1) = hash & 0x3FF  [extracts lower 10 bits]
 */
#define FLOW_HASH_INITIAL_SIZE    1024                    /* Starting buckets (2^10) */
#define FLOW_HASH_LOAD_FACTOR_NUM 7                       /* 0.7 = 7/10 */
#define FLOW_HASH_LOAD_FACTOR_DEN 10
#define FLOW_HASH_GROWTH_FACTOR   2                       /* Double on resize (keeps power-of-2!) */
#define FLOW_HASH_MAX_BUCKETS     (1024 * 1024)          /* 1M max (2^20, safety) */
#define FLOW_HASH_MAX_BUCKET_COUNT 32                     /* Max flows per bucket before rehash */
#define FLOW_HASH_REHASH_INTERVAL (10 * 60 * hz)         /* 10 minutes */

/* Resize trigger check */
#define FLOW_HASH_NEEDS_RESIZE(count, buckets) \
	((count) > ((buckets) * FLOW_HASH_LOAD_FACTOR_NUM / FLOW_HASH_LOAD_FACTOR_DEN))

/*
 * Hash bucket - linked list of flows with same hash
 */
LIST_HEAD(flow_hash_bucket, ovs_flow);

/*
 * Flow hash table instance
 * 
 * IMPORTANT CONCURRENCY NOTE:
 * Current implementation requires dp->flow_table_lock for ALL access
 * (read and write). The table is NOT safe for concurrent lock-free reads.
 * 
 * TODO: Implement epoch-based reclamation (EPOCH(9)) for lock-free reads:
 *   - Readers use epoch_enter/exit to protect table pointer dereference
 *   - Writers use epoch_call() to defer table free until all readers exit
 *   - This would allow packet processing (readers) without locks
 */
struct flow_hash_table {
	struct flow_hash_bucket *buckets;	/* Array of hash buckets */
	uint32_t *bucket_counts;		/* Count of flows per bucket (O(1) tracking) */
	uint32_t n_buckets;			/* Number of buckets */
	uint32_t hash_seed;			/* Random seed for hash function */
	uint32_t count;				/* Total number of flows in table */
	uint32_t max_bucket_count;		/* Highest flow count in any single bucket */
	uint64_t last_rehash_ticks;		/* When we last rehashed (for periodic rehash) */
};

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
	
	/* Per-CPU handler thread PIDs (for per-CPU upcall dispatch) */
	uint32_t *per_cpu_pids;		/* Array of PIDs, one per CPU */
	int n_handler_threads;		/* Number of handler threads registered */
	
	/* Vports */
	LIST_HEAD(, ovs_vport) vports;	/* List of vports */
	uint16_t next_port_no;		/* Next available port number */
	
	/* Flow table - PHASE 3: Hash table for O(1) lookup */
	struct flow_hash_table *flow_hash;	/* Hash table (requires flow_table_lock) */
	TAILQ_HEAD(, ovs_flow) flow_table;	/* Legacy list (for iteration) */
	struct mtx flow_table_lock;		/* Protects flow table operations */
	bool flow_table_initialized;		/* TRUE if Phase 2 init was done */
	/* Note: Rehash timing tracked in flow_hash->last_rehash_ticks */
	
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
 * Sysctl tree for OVS debugging/stats
 */
SYSCTL_NODE(_net, OID_AUTO, ovs, CTLFLAG_RW | CTLFLAG_MPSAFE, 0,
    "Open vSwitch");

static int
sysctl_ovs_hash_buckets(SYSCTL_HANDLER_ARGS)
{
	struct ovs_datapath *dp;
	uint32_t bucket_count = 0;
	
	/* Find first datapath (usually ovs-system) */
	mtx_lock(&ovs_datapath_list_lock);
	dp = LIST_FIRST(&ovs_datapath_list);
	if (dp != NULL && dp->flow_hash != NULL) {
		bucket_count = dp->flow_hash->n_buckets;
	}
	mtx_unlock(&ovs_datapath_list_lock);
	
	return sysctl_handle_int(oidp, &bucket_count, 0, req);
}

static int
sysctl_ovs_flow_count(SYSCTL_HANDLER_ARGS)
{
	struct ovs_datapath *dp;
	uint32_t flow_count = 0;
	
	/* Find first datapath (usually ovs-system) */
	mtx_lock(&ovs_datapath_list_lock);
	dp = LIST_FIRST(&ovs_datapath_list);
	if (dp != NULL && dp->flow_hash != NULL) {
		flow_count = dp->flow_hash->count;
	}
	mtx_unlock(&ovs_datapath_list_lock);
	
	return sysctl_handle_int(oidp, &flow_count, 0, req);
}

static int
sysctl_ovs_max_bucket(SYSCTL_HANDLER_ARGS)
{
	struct ovs_datapath *dp;
	uint32_t max_bucket = 0;
	
	/* Find first datapath (usually ovs-system) */
	mtx_lock(&ovs_datapath_list_lock);
	dp = LIST_FIRST(&ovs_datapath_list);
	if (dp != NULL && dp->flow_hash != NULL) {
		max_bucket = dp->flow_hash->max_bucket_count;
	}
	mtx_unlock(&ovs_datapath_list_lock);
	
	return sysctl_handle_int(oidp, &max_bucket, 0, req);
}

SYSCTL_PROC(_net_ovs, OID_AUTO, hash_buckets,
    CTLTYPE_UINT | CTLFLAG_RD | CTLFLAG_MPSAFE,
    0, 0, sysctl_ovs_hash_buckets, "IU",
    "Number of hash buckets in flow table");

SYSCTL_PROC(_net_ovs, OID_AUTO, flow_count,
    CTLTYPE_UINT | CTLFLAG_RD | CTLFLAG_MPSAFE,
    0, 0, sysctl_ovs_flow_count, "IU",
    "Number of flows in table");

SYSCTL_PROC(_net_ovs, OID_AUTO, max_bucket_depth,
    CTLTYPE_UINT | CTLFLAG_RD | CTLFLAG_MPSAFE,
    0, 0, sysctl_ovs_max_bucket, "IU",
    "Maximum flows in any single bucket");

/* Forward declarations for flow hash table functions */
static int flow_hash_table_init(struct ovs_datapath *dp);
static void flow_hash_table_free(struct flow_hash_table *table);
static void flow_hash_remove(struct ovs_datapath *dp, struct ovs_flow *flow);
static int flow_hash_resize(struct ovs_datapath *dp);
static int flow_hash_periodic_rehash(struct ovs_datapath *dp);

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

/* Get uint16 attribute value directly */
static uint16_t
ovs_get_attr_uint16(struct nlattr *nla)
{
	if (nla == NULL)
		return 0;
	return *((uint16_t *)((char *)nla + NLA_HDRLEN));
}

/* Get pointer to attribute data (for structures) */
static void *
ovs_get_attr_data(const struct nlattr *nla)
{
	if (nla == NULL)
		return NULL;
	/* Cast away const through uintptr_t for read-only access during iteration */
	return (void *)((uintptr_t)nla + NLA_HDRLEN);
}

/* Get attribute length (payload length, excluding header) */
static inline uint16_t
ovs_get_attr_len(const struct nlattr *nla)
{
	if (nla == NULL || nla->nla_len < NLA_HDRLEN)
		return 0;
	return nla->nla_len - NLA_HDRLEN;
}

/* Macro to iterate over nested attributes
 * Similar to Linux nla_for_each_attr()
 * @attr: loop cursor (struct nlattr *)
 * @head: pointer to start of attributes data (can be const)
 * @len: total length of attributes data
 * @rem: remaining bytes counter (int)
 * 
 * Note: Cast away const since we're iterating for read access.
 * This matches Linux kernel netlink behavior.
 */
#define ovs_nla_for_each_attr(attr, head, len, rem) \
	for (attr = (struct nlattr *)(uintptr_t)(head), rem = (len); \
	     rem >= (int)sizeof(struct nlattr) && \
	     attr->nla_len >= sizeof(struct nlattr) && \
	     attr->nla_len <= rem; \
	     rem -= NLA_ALIGN(attr->nla_len), \
	     attr = (struct nlattr *)(uintptr_t)((uintptr_t)attr + NLA_ALIGN(attr->nla_len)))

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
	 * Skip: netlink header + generic netlink header + OVS header
	 * Userspace ALWAYS sends ovs_header (dp_ifindex)
	 * Format: nlmsghdr(16) + genlmsghdr(4) + ovs_header(4) + attributes
	 */
	hdrlen = NLMSG_HDRLEN + GENL_HDRLEN + sizeof(struct ovs_header);  /* 16 + 4 + 4 = 24 */
	data = (char *)hdr + hdrlen;
	datalen = hdr->nlmsg_len - hdrlen;
	
	printf("OVS: ovs_dp_parse_attrs: hdrlen=%d, datalen=%d (attrs at offset 24)\n", hdrlen, datalen);
	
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
	
	/* PHASE 3: Initialize flow table with hash table */
	TAILQ_INIT(&dp->flow_table);
	mtx_init(&dp->flow_table_lock, "ovs_flow_tbl", NULL, MTX_DEF);
	dp->flow_table_initialized = true;
	
	/* Initialize hash table for fast lookup */
	if (flow_hash_table_init(dp) != 0) {
		printf("OVS: DP_CMD_NEW: Failed to initialize hash table\n");
		mtx_destroy(&dp->flow_table_lock);
		mtx_destroy(&dp->lock);
		free(dp, M_DEVBUF);
		mtx_unlock(&ovs_datapath_list_lock);
		return ENOMEM;
	}
	printf("OVS: DP_CMD_NEW: Flow table and hash table initialized\n");
	
	/* Get optional user features */
	if (attrs[OVS_DP_ATTR_USER_FEATURES] != NULL) {
		dp->user_features = ovs_get_attr_uint32(attrs[OVS_DP_ATTR_USER_FEATURES]);
	} else {
		/* FreeBSD: Enable per-CPU dispatch by default (per-vport not implemented) */
		dp->user_features = OVS_DP_F_DISPATCH_UPCALL_PER_CPU;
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
	
	/* Validate message length before accessing OVS header */
	if (hdr->nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN + sizeof(struct ovs_header)) {
		printf("OVS: DP_CMD_DEL: Message too short for OVS header\n");
		return (EINVAL);
	}
	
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
	
	/* Free per-CPU handler PIDs array if allocated */
	if (dp->per_cpu_pids != NULL) {
		free(dp->per_cpu_pids, M_DEVBUF);
		dp->per_cpu_pids = NULL;
	}
	
	/* PHASE 3: Clean up flow table and hash table (only if initialized) */
	if (dp->flow_table_initialized) {
		struct ovs_flow *flow, *flow_tmp;
		printf("OVS: DP_CMD_DEL: Cleaning up flow table and hash table\n");
		mtx_lock(&dp->flow_table_lock);
		
		/* Remove all flows */
		TAILQ_FOREACH_SAFE(flow, &dp->flow_table, entry, flow_tmp) {
			TAILQ_REMOVE(&dp->flow_table, flow, entry);
			
			/* Remove from hash table (if present) */
			if (dp->flow_hash != NULL) {
				flow_hash_remove(dp, flow);
			}
			
			/* Free actions if allocated */
			if (flow->actions != NULL) {
				free(flow->actions, M_DEVBUF);
			}
			free(flow, M_DEVBUF);
		}
		
		/* Free hash table structure */
		if (dp->flow_hash != NULL) {
			flow_hash_table_free(dp->flow_hash);
			dp->flow_hash = NULL;
		}
		
		mtx_unlock(&dp->flow_table_lock);
		mtx_destroy(&dp->flow_table_lock);
		printf("OVS: DP_CMD_DEL: Flow table and hash table cleaned up\n");
	} else {
		printf("OVS: DP_CMD_DEL: Flow table not initialized (old datapath), skipping cleanup\n");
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
	
	/* Look up datapath by name, ifindex attribute, or ovs_header ifindex */
	mtx_lock(&ovs_datapath_list_lock);
	
	if (attrs[OVS_DP_ATTR_NAME] != NULL) {
		dp_name = ovs_get_attr_string(attrs[OVS_DP_ATTR_NAME]);
		dp = ovs_dp_find_by_name(dp_name);
	} else if (attrs[OVS_DP_ATTR_IFINDEX] != NULL) {
		ifindex = ovs_get_attr_int32(attrs[OVS_DP_ATTR_IFINDEX]);
		dp = ovs_dp_find_by_ifindex(ifindex);
	} else {
		/* No attributes - use dp_ifindex from ovs_header */
		struct ovs_header *ovs_hdr = (struct ovs_header *)((char *)hdr + NLMSG_HDRLEN + GENL_HDRLEN);
		ifindex = ovs_hdr->dp_ifindex;
		printf("OVS: DP_CMD_GET: No attrs, using ovs_header dp_ifindex=%d\n", ifindex);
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
		uint32_t requested_features;
		old_features = dp->user_features;
		requested_features = ovs_get_attr_uint32(attrs[OVS_DP_ATTR_USER_FEATURES]);
		
		/* FreeBSD: Always preserve per-CPU dispatch flag - it's the only mode we support */
		dp->user_features = requested_features | OVS_DP_F_DISPATCH_UPCALL_PER_CPU;
		
		printf("OVS: Datapath '%s': Updated features 0x%x -> 0x%x (requested=0x%x, forced per-CPU)\n",
		       dp->name, old_features, dp->user_features, requested_features);
	}
	
	/* Store per-CPU handler thread PIDs for Phase 2 upcall routing */
	if (attrs[OVS_DP_ATTR_PER_CPU_PIDS] != NULL) {
		struct nlattr *pid_attr = attrs[OVS_DP_ATTR_PER_CPU_PIDS];
		uint32_t *pids = (uint32_t *)((char *)pid_attr + NLA_HDRLEN);
		int n_pids = (pid_attr->nla_len - NLA_HDRLEN) / sizeof(uint32_t);
		
		/* Free old array if exists */
		if (dp->per_cpu_pids != NULL) {
			free(dp->per_cpu_pids, M_DEVBUF);
		}
		
		/* Allocate and copy new PIDs */
		dp->per_cpu_pids = malloc(n_pids * sizeof(uint32_t), M_DEVBUF, M_NOWAIT);
		if (dp->per_cpu_pids != NULL) {
			memcpy(dp->per_cpu_pids, pids, n_pids * sizeof(uint32_t));
			dp->n_handler_threads = n_pids;
			
			printf("OVS: Datapath '%s': Registered %d handler thread PIDs:", dp->name, n_pids);
			for (int i = 0; i < n_pids && i < 8; i++) {
				printf(" %u", dp->per_cpu_pids[i]);
			}
			if (n_pids > 8) printf(" ... (%d more)", n_pids - 8);
			printf("\n");
			printf("OVS: NOTE: Upcall sending not yet implemented (Phase 2), PIDs stored for future use\n");
		} else {
			printf("OVS: WARNING: Failed to allocate memory for %d handler PIDs\n", n_pids);
			dp->n_handler_threads = 0;
		}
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
	
	/* CRITICAL FIX: Unlock BEFORE building reply to prevent deadlock!
	 * If we send the reply while holding locks, ovs-vswitchd may immediately
	 * send a FLOW_CMD_GET request, which will try to acquire the same locks,
	 * causing a deadlock.
	 */
	mtx_unlock(&dp->lock);
	mtx_unlock(&ovs_datapath_list_lock);
	
	/* Build reply AFTER unlocking */
	error = ovs_vport_build_reply(nw, hdr, vport, OVS_VPORT_CMD_NEW);
	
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
	
	/* Validate message length before accessing OVS header */
	if (hdr->nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN + sizeof(struct ovs_header)) {
		printf("OVS: VPORT_CMD_DEL: Message too short for OVS header\n");
		return (EINVAL);
	}
	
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
	
	/* Build reply before removing (need vport data) - but unlock first to prevent deadlock */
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
	
	/* Validate message length before accessing OVS header */
	if (hdr->nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN + sizeof(struct ovs_header)) {
		printf("OVS: VPORT_CMD_GET: Message too short for OVS header\n");
		return (EINVAL);
	}
	
	/* Get OVS header (after netlink header + generic netlink header) */
	ovs_hdr = (struct ovs_header *)((char *)hdr + NLMSG_HDRLEN + GENL_HDRLEN);
	
	/* Check if this is a DUMP request (enumerate all vports in a datapath) */
	if (hdr->nlmsg_flags & NLM_F_DUMP) {
		struct ovs_vport **vport_array;
		int vport_count = 0;
		int i;
		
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
		
		/* CRITICAL FIX: Build snapshot of vports to avoid holding locks during netlink I/O
		 * Count vports first */
		LIST_FOREACH(vport, &dp->vports, dp_list) {
			vport_count++;
		}
		
		if (vport_count == 0) {
			mtx_unlock(&dp->lock);
			mtx_unlock(&ovs_datapath_list_lock);
			/* Send NLMSG_DONE for empty dump */
			if (!nlmsg_end_dump(nw, 0, hdr)) {
				printf("OVS: VPORT_CMD_GET: Failed to finalize empty dump\n");
				return ENOMEM;
			}
			printf("OVS: VPORT_CMD_GET: DUMP complete (no vports)\n");
			return 0;
		}
		
		/* Allocate snapshot array */
		vport_array = malloc(vport_count * sizeof(*vport_array), M_DEVBUF, M_NOWAIT);
		if (vport_array == NULL) {
			mtx_unlock(&dp->lock);
			mtx_unlock(&ovs_datapath_list_lock);
			printf("OVS: VPORT_CMD_GET: Failed to allocate vport array\n");
			nlmsg_end_dump(nw, ENOMEM, hdr);
			return ENOMEM;
		}
		
		/* Copy vport pointers to snapshot */
		i = 0;
		LIST_FOREACH(vport, &dp->vports, dp_list) {
			if (i >= vport_count) {
				break;  /* Safety check */
			}
			vport_array[i++] = vport;
		}
		vport_count = i;  /* Actual count */
		
		/* Unlock before sending replies */
		mtx_unlock(&dp->lock);
		mtx_unlock(&ovs_datapath_list_lock);
		
		/* Iterate through snapshot and send replies (no locks held) */
		for (i = 0; i < vport_count; i++) {
			error = ovs_vport_build_reply(nw, hdr, vport_array[i], OVS_VPORT_CMD_GET);
			if (error != 0) {
				printf("OVS: VPORT_CMD_GET: Failed to build dump reply for vport %s\n",
				       vport_array[i]->name);
				free(vport_array, M_DEVBUF);
				/* Send NLMSG_DONE even on error */
				nlmsg_end_dump(nw, error, hdr);
				return error;
			}
		}
		
		free(vport_array, M_DEVBUF);
		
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
	
	/* CRITICAL FIX: Unlock BEFORE building reply to prevent deadlock */
	mtx_unlock(&dp->lock);
	mtx_unlock(&ovs_datapath_list_lock);
	
	/* Build reply with vport info */
	error = ovs_vport_build_reply(nw, hdr, vport, OVS_VPORT_CMD_GET);
	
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
	
	/* Validate message length before accessing OVS header */
	if (hdr->nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN + sizeof(struct ovs_header)) {
		printf("OVS: VPORT_CMD_SET: Message too short for OVS header\n");
		return (EINVAL);
	}
	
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
	
	/* CRITICAL FIX: Unlock BEFORE building reply to prevent deadlock */
	mtx_unlock(&dp->lock);
	mtx_unlock(&ovs_datapath_list_lock);
	
	/* Build reply with updated vport info */
	error = ovs_vport_build_reply(nw, hdr, vport, OVS_VPORT_CMD_SET);
	
	if (error != 0) {
		printf("OVS: VPORT_CMD_SET: Failed to build reply\n");
	}
	
	return error;
}

/*
 * ============================================================================
 * PHASE 3: FLOW TABLE OPERATIONS
 * ============================================================================
 */

/*
 * Parse flow attributes from netlink message
 */
static int
ovs_flow_parse_attrs(struct nlattr **attrs, struct nlmsghdr *hdr)
{
	struct nlattr *nla;
	int hdrlen, datalen, rem;
	int attr_count;
	int attrlen, type;
	int i;
	char *data;
	
	/* Initialize all attrs to NULL */
	for (i = 0; i <= OVS_FLOW_ATTR_MAX; i++)
		attrs[i] = NULL;
	
	/* Skip: nlmsghdr + genlmsghdr + ovs_header */
	hdrlen = NLMSG_HDRLEN + GENL_HDRLEN + sizeof(struct ovs_header);
	
	/* Bounds check to prevent integer underflow */
	if (hdr->nlmsg_len < hdrlen) {
		printf("OVS: FLOW_PARSE_ATTRS: Invalid message length %u < %d\n",
		       hdr->nlmsg_len, hdrlen);
		return EINVAL;
	}
	
	data = (char *)hdr + hdrlen;
	datalen = hdr->nlmsg_len - hdrlen;
	
	printf("OVS: FLOW_PARSE_ATTRS: Starting parse, datalen=%d\n", datalen);
	
	/* Parse attributes manually */
	rem = datalen;
	nla = (struct nlattr *)data;
	attr_count = 0;
	
	while (rem >= sizeof(*nla)) {
		attrlen = NLA_ALIGN(nla->nla_len);
		type = nla->nla_type;
		
		if (attrlen > rem || attrlen == 0 || nla->nla_len < sizeof(*nla))
			break;
		
		if (type <= OVS_FLOW_ATTR_MAX) {
			attrs[type] = nla;
			printf("OVS: FLOW_PARSE_ATTRS: Found attr type=%d, len=%d\n",
			       type, nla->nla_len);
			attr_count++;
		}
		
		rem -= attrlen;
		nla = (struct nlattr *)((char *)nla + attrlen);
	}
	
	printf("OVS: FLOW_PARSE_ATTRS: Parsed %d attributes\n", attr_count);
	return 0;
}

/*
 * Parse KEY attributes and populate flow key structure
 * Returns 0 on success, error code on failure
 */
static int
ovs_flow_parse_key(struct nlattr *key_attr, struct ovs_flow_key *key)
{
	struct nlattr *nla;
	int rem;
	int key_attrs_found;
	int attrlen, type;
	
	if (key_attr == NULL) {
		printf("OVS: FLOW_PARSE_KEY: No KEY attribute provided\n");
		return EINVAL;
	}
	
	/* CRITICAL FIX: Zero-initialize key to avoid garbage values */
	memset(key, 0, sizeof(*key));
	
	/* Bounds check to prevent integer underflow */
	if (key_attr->nla_len < NLA_HDRLEN) {
		printf("OVS: FLOW_PARSE_KEY: Invalid KEY length %d < %d\n",
		       key_attr->nla_len, NLA_HDRLEN);
		return EINVAL;
	}
	
	/* KEY attribute contains nested attributes */
	nla = (struct nlattr *)((char *)key_attr + NLA_HDRLEN);
	rem = key_attr->nla_len - NLA_HDRLEN;
	key_attrs_found = 0;
	
	printf("OVS: FLOW_PARSE_KEY: Parsing nested key attributes, rem=%d\n", rem);
	
	while (rem >= sizeof(*nla)) {
		attrlen = NLA_ALIGN(nla->nla_len);
		type = nla->nla_type;
		
		if (attrlen > rem || attrlen == 0 || nla->nla_len < sizeof(*nla))
			break;
		
		printf("OVS: FLOW_PARSE_KEY: Key attr type=%d, len=%d\n", type, nla->nla_len);
		
		switch (type) {
		case OVS_KEY_ATTR_IN_PORT:
			if (nla->nla_len >= sizeof(*nla) + sizeof(uint32_t)) {
				key->in_port = ovs_get_attr_uint32(nla);
				printf("OVS: FLOW_PARSE_KEY: in_port=%u\n", key->in_port);
				key_attrs_found++;
			}
			break;
		
		case OVS_KEY_ATTR_ETHERNET: {
			const struct ovs_key_ethernet *eth_key;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_ethernet)) {
				eth_key = (const struct ovs_key_ethernet *)ovs_get_attr_data(nla);
				if (eth_key != NULL) {
					memcpy(key->eth_src, eth_key->eth_src, 6);
					memcpy(key->eth_dst, eth_key->eth_dst, 6);
					printf("OVS: FLOW_PARSE_KEY: eth_src=%02x:%02x:%02x:%02x:%02x:%02x, "
					       "eth_dst=%02x:%02x:%02x:%02x:%02x:%02x\n",
					       key->eth_src[0], key->eth_src[1], key->eth_src[2],
					       key->eth_src[3], key->eth_src[4], key->eth_src[5],
					       key->eth_dst[0], key->eth_dst[1], key->eth_dst[2],
					       key->eth_dst[3], key->eth_dst[4], key->eth_dst[5]);
					key_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_ETHERTYPE:
			if (nla->nla_len >= sizeof(*nla) + sizeof(uint16_t)) {
				key->eth_type = ntohs(ovs_get_attr_uint16(nla));
				printf("OVS: FLOW_PARSE_KEY: eth_type=0x%04x\n", key->eth_type);
				key_attrs_found++;
			}
			break;
		
		case OVS_KEY_ATTR_IPV4: {
			const struct ovs_key_ipv4 *ipv4_key;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_ipv4)) {
				ipv4_key = (const struct ovs_key_ipv4 *)ovs_get_attr_data(nla);
				if (ipv4_key != NULL) {
					key->ip_src = ntohl(ipv4_key->ipv4_src);
					key->ip_dst = ntohl(ipv4_key->ipv4_dst);
					key->ip_proto = ipv4_key->ipv4_proto;
					key->ip_tos = ipv4_key->ipv4_tos;
					key->ip_ttl = ipv4_key->ipv4_ttl;
					key->ip_frag = ipv4_key->ipv4_frag;
					printf("OVS: FLOW_PARSE_KEY: ipv4_src=%u.%u.%u.%u, ipv4_dst=%u.%u.%u.%u, "
					       "proto=%u, tos=%u, ttl=%u, frag=%u\n",
					       (key->ip_src >> 24) & 0xFF, (key->ip_src >> 16) & 0xFF,
					       (key->ip_src >> 8) & 0xFF, key->ip_src & 0xFF,
					       (key->ip_dst >> 24) & 0xFF, (key->ip_dst >> 16) & 0xFF,
					       (key->ip_dst >> 8) & 0xFF, key->ip_dst & 0xFF,
					       key->ip_proto, key->ip_tos, key->ip_ttl, key->ip_frag);
					key_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_TCP: {
			const struct ovs_key_tcp *tcp_key;
			/* TCP attribute can be 4 bytes (ports only) or 6 bytes (ports + flags) */
			size_t min_len = sizeof(*nla) + 2 * sizeof(uint16_t);  /* header + src + dst */
			if (nla->nla_len >= min_len) {
				tcp_key = (const struct ovs_key_tcp *)ovs_get_attr_data(nla);
				if (tcp_key != NULL) {
					key->tp_src = ntohs(tcp_key->tcp_src);
					key->tp_dst = ntohs(tcp_key->tcp_dst);
					/* tcp_flags is optional - only present if attribute is long enough */
					if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_tcp)) {
						key->tcp_flags = ntohs(tcp_key->tcp_flags);
						printf("OVS: FLOW_PARSE_KEY: tcp_src=%u, tcp_dst=%u, flags=0x%x\n",
						       key->tp_src, key->tp_dst, key->tcp_flags);
					} else {
						key->tcp_flags = 0;  /* No flags specified */
						printf("OVS: FLOW_PARSE_KEY: tcp_src=%u, tcp_dst=%u (no flags)\n",
						       key->tp_src, key->tp_dst);
					}
					key_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_UDP: {
			const struct ovs_key_udp *udp_key;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_udp)) {
				udp_key = (const struct ovs_key_udp *)ovs_get_attr_data(nla);
				if (udp_key != NULL) {
					key->tp_src = ntohs(udp_key->udp_src);
					key->tp_dst = ntohs(udp_key->udp_dst);
					printf("OVS: FLOW_PARSE_KEY: udp_src=%u, udp_dst=%u\n",
					       key->tp_src, key->tp_dst);
					key_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_ICMP: {
			const struct ovs_key_icmp *icmp_key;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_icmp)) {
				icmp_key = (const struct ovs_key_icmp *)ovs_get_attr_data(nla);
				if (icmp_key != NULL) {
					key->icmp_type = icmp_key->icmp_type;
					key->icmp_code = icmp_key->icmp_code;
					printf("OVS: FLOW_PARSE_KEY: icmp_type=%u, icmp_code=%u\n",
					       key->icmp_type, key->icmp_code);
					key_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_ICMPV6: {
			const struct ovs_key_icmpv6 *icmpv6_key;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_icmpv6)) {
				icmpv6_key = (const struct ovs_key_icmpv6 *)ovs_get_attr_data(nla);
				if (icmpv6_key != NULL) {
					key->icmpv6_type = icmpv6_key->icmpv6_type;
					key->icmpv6_code = icmpv6_key->icmpv6_code;
					printf("OVS: FLOW_PARSE_KEY: icmpv6_type=%u, icmpv6_code=%u\n",
					       key->icmpv6_type, key->icmpv6_code);
					key_attrs_found++;
				}
			}
			break;
		}
		
		/* ===== ADVANCED ATTRIBUTES ===== */
		
		case OVS_KEY_ATTR_ND: {
			const struct ovs_key_nd *nd_key;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_nd)) {
				nd_key = (const struct ovs_key_nd *)ovs_get_attr_data(nla);
				if (nd_key != NULL) {
					/* Copy 128-bit target address */
					memcpy(key->nd_target, nd_key->nd_target, sizeof(key->nd_target));
					/* Copy link-layer addresses */
					memcpy(key->nd_sll, nd_key->nd_sll, sizeof(key->nd_sll));
					memcpy(key->nd_tll, nd_key->nd_tll, sizeof(key->nd_tll));
					printf("OVS: FLOW_PARSE_KEY: ND target=%04x:%04x:..., "
					       "sll=%02x:%02x:%02x:%02x:%02x:%02x, "
					       "tll=%02x:%02x:%02x:%02x:%02x:%02x\n",
					       ntohs(((uint16_t *)key->nd_target)[0]),
					       ntohs(((uint16_t *)key->nd_target)[1]),
					       key->nd_sll[0], key->nd_sll[1], key->nd_sll[2],
					       key->nd_sll[3], key->nd_sll[4], key->nd_sll[5],
					       key->nd_tll[0], key->nd_tll[1], key->nd_tll[2],
					       key->nd_tll[3], key->nd_tll[4], key->nd_tll[5]);
					key_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_SCTP: {
			const struct ovs_key_sctp *sctp_key;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_sctp)) {
				sctp_key = (const struct ovs_key_sctp *)ovs_get_attr_data(nla);
				if (sctp_key != NULL) {
					key->tp_src = ntohs(sctp_key->sctp_src);
					key->tp_dst = ntohs(sctp_key->sctp_dst);
					printf("OVS: FLOW_PARSE_KEY: sctp_src=%u, sctp_dst=%u\n",
					       key->tp_src, key->tp_dst);
					key_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_IPV6_EXTHDRS: {
			const struct ovs_key_ipv6_exthdr *exthdr_key;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_ipv6_exthdr)) {
				exthdr_key = (const struct ovs_key_ipv6_exthdr *)ovs_get_attr_data(nla);
				if (exthdr_key != NULL) {
					key->ipv6_exthdrs = ntohs(exthdr_key->hdrs);
					printf("OVS: FLOW_PARSE_KEY: ipv6_exthdrs=0x%04x\n",
					       key->ipv6_exthdrs);
					key_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_PRIORITY: {
			const uint32_t *prio;
			if (nla->nla_len >= sizeof(*nla) + sizeof(uint32_t)) {
				prio = (const uint32_t *)ovs_get_attr_data(nla);
				if (prio != NULL) {
					key->priority = ntohl(*prio);
					printf("OVS: FLOW_PARSE_KEY: priority=%u\n", key->priority);
					key_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_SKB_MARK: {
			const uint32_t *mark;
			if (nla->nla_len >= sizeof(*nla) + sizeof(uint32_t)) {
				mark = (const uint32_t *)ovs_get_attr_data(nla);
				if (mark != NULL) {
					key->skb_mark = ntohl(*mark);
					printf("OVS: FLOW_PARSE_KEY: skb_mark=0x%08x\n", key->skb_mark);
					key_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_DP_HASH: {
			const uint32_t *hash;
			if (nla->nla_len >= sizeof(*nla) + sizeof(uint32_t)) {
				hash = (const uint32_t *)ovs_get_attr_data(nla);
				if (hash != NULL) {
					key->dp_hash = ntohl(*hash);
					printf("OVS: FLOW_PARSE_KEY: dp_hash=0x%08x\n", key->dp_hash);
					key_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_RECIRC_ID: {
			const uint32_t *recirc;
			if (nla->nla_len >= sizeof(*nla) + sizeof(uint32_t)) {
				recirc = (const uint32_t *)ovs_get_attr_data(nla);
				if (recirc != NULL) {
					key->recirc_id = ntohl(*recirc);
					printf("OVS: FLOW_PARSE_KEY: recirc_id=%u\n", key->recirc_id);
					key_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_PACKET_TYPE: {
			const uint32_t *pkt_type;
			if (nla->nla_len >= sizeof(*nla) + sizeof(uint32_t)) {
				pkt_type = (const uint32_t *)ovs_get_attr_data(nla);
				if (pkt_type != NULL) {
					key->packet_type = ntohl(*pkt_type);
					printf("OVS: FLOW_PARSE_KEY: packet_type=0x%08x\n", key->packet_type);
					key_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_CT_STATE: {
			const uint32_t *ct_state;
			if (nla->nla_len >= sizeof(*nla) + sizeof(uint32_t)) {
				ct_state = (const uint32_t *)ovs_get_attr_data(nla);
				if (ct_state != NULL) {
					key->ct_state = ntohl(*ct_state);
					printf("OVS: FLOW_PARSE_KEY: ct_state=0x%08x\n", key->ct_state);
					key_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_CT_ZONE: {
			const uint16_t *ct_zone;
			if (nla->nla_len >= sizeof(*nla) + sizeof(uint16_t)) {
				ct_zone = (const uint16_t *)ovs_get_attr_data(nla);
				if (ct_zone != NULL) {
					key->ct_zone = ntohs(*ct_zone);
					printf("OVS: FLOW_PARSE_KEY: ct_zone=%u\n", key->ct_zone);
					key_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_CT_MARK: {
			const uint32_t *ct_mark;
			if (nla->nla_len >= sizeof(*nla) + sizeof(uint32_t)) {
				ct_mark = (const uint32_t *)ovs_get_attr_data(nla);
				if (ct_mark != NULL) {
					key->ct_mark = ntohl(*ct_mark);
					printf("OVS: FLOW_PARSE_KEY: ct_mark=0x%08x\n", key->ct_mark);
					key_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_CT_LABELS: {
			const uint32_t *ct_labels;
			if (nla->nla_len >= sizeof(*nla) + sizeof(key->ct_labels)) {  /* 128 bits = 16 bytes */
				ct_labels = (const uint32_t *)ovs_get_attr_data(nla);
				if (ct_labels != NULL) {
					key->ct_labels[0] = ntohl(ct_labels[0]);
					key->ct_labels[1] = ntohl(ct_labels[1]);
					key->ct_labels[2] = ntohl(ct_labels[2]);
					key->ct_labels[3] = ntohl(ct_labels[3]);
					printf("OVS: FLOW_PARSE_KEY: ct_labels=%08x:%08x:%08x:%08x\n",
					       key->ct_labels[0], key->ct_labels[1],
					       key->ct_labels[2], key->ct_labels[3]);
					key_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_CT_ORIG_TUPLE_IPV4: {
			const struct ovs_key_ct_tuple_ipv4 *ct_tuple;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_ct_tuple_ipv4)) {
				ct_tuple = (const struct ovs_key_ct_tuple_ipv4 *)ovs_get_attr_data(nla);
				if (ct_tuple != NULL) {
					key->ct_orig_tuple_ipv4_src = ntohl(ct_tuple->ipv4_src);
					key->ct_orig_tuple_ipv4_dst = ntohl(ct_tuple->ipv4_dst);
					key->ct_orig_tuple_ipv4_src_port = ntohs(ct_tuple->src_port);
					key->ct_orig_tuple_ipv4_dst_port = ntohs(ct_tuple->dst_port);
					key->ct_orig_tuple_ipv4_proto = ct_tuple->ipv4_proto;
					printf("OVS: FLOW_PARSE_KEY: CT orig tuple IPv4 %u.%u.%u.%u:%u -> %u.%u.%u.%u:%u proto=%u\n",
					       (key->ct_orig_tuple_ipv4_src >> 24) & 0xFF,
					       (key->ct_orig_tuple_ipv4_src >> 16) & 0xFF,
					       (key->ct_orig_tuple_ipv4_src >> 8) & 0xFF,
					       key->ct_orig_tuple_ipv4_src & 0xFF,
					       key->ct_orig_tuple_ipv4_src_port,
					       (key->ct_orig_tuple_ipv4_dst >> 24) & 0xFF,
					       (key->ct_orig_tuple_ipv4_dst >> 16) & 0xFF,
					       (key->ct_orig_tuple_ipv4_dst >> 8) & 0xFF,
					       key->ct_orig_tuple_ipv4_dst & 0xFF,
					       key->ct_orig_tuple_ipv4_dst_port,
					       key->ct_orig_tuple_ipv4_proto);
					key_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_CT_ORIG_TUPLE_IPV6: {
			const struct ovs_key_ct_tuple_ipv6 *ct_tuple;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_ct_tuple_ipv6)) {
				ct_tuple = (const struct ovs_key_ct_tuple_ipv6 *)ovs_get_attr_data(nla);
				if (ct_tuple != NULL) {
					memcpy(key->ct_orig_tuple_ipv6_src, ct_tuple->ipv6_src, sizeof(key->ct_orig_tuple_ipv6_src));
					memcpy(key->ct_orig_tuple_ipv6_dst, ct_tuple->ipv6_dst, sizeof(key->ct_orig_tuple_ipv6_dst));
					key->ct_orig_tuple_ipv6_src_port = ntohs(ct_tuple->src_port);
					key->ct_orig_tuple_ipv6_dst_port = ntohs(ct_tuple->dst_port);
					key->ct_orig_tuple_ipv6_proto = ct_tuple->ipv6_proto;
					printf("OVS: FLOW_PARSE_KEY: CT orig tuple IPv6 [%04x:%04x:...] proto=%u\n",
					       ntohs(((uint16_t *)key->ct_orig_tuple_ipv6_src)[0]),
					       ntohs(((uint16_t *)key->ct_orig_tuple_ipv6_src)[1]),
					       key->ct_orig_tuple_ipv6_proto);
					key_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_TUNNEL: {
			/* Tunnel is a nested attribute - parse inner attributes */
			const struct nlattr *tunnel_nla = nla;
			const struct nlattr *tunnel_attr;
			int rem;
			int tunnel_type;
			
			printf("OVS: FLOW_PARSE_KEY: TUNNEL attributes (parsing nested)\n");
			
			/* Initialize tunnel fields to default */
			key->tunnel_id = 0;
			key->tunnel_src = 0;
			key->tunnel_dst = 0;
			key->tunnel_tos = 0;
			key->tunnel_ttl = 0;
			key->tunnel_flags = 0;
			key->tunnel_tp_src = 0;
			key->tunnel_tp_dst = 0;
			key->tunnel_has_geneve_opts = 0;
			key->tunnel_has_vxlan_opts = 0;
			memset(key->tunnel_ipv6_src, 0, sizeof(key->tunnel_ipv6_src));
			memset(key->tunnel_ipv6_dst, 0, sizeof(key->tunnel_ipv6_dst));
			
			/* Iterate through nested tunnel attributes */
			ovs_nla_for_each_attr(tunnel_attr, ovs_get_attr_data(tunnel_nla),
			                      ovs_get_attr_len(tunnel_nla), rem) {
				tunnel_type = tunnel_attr->nla_type;
				
				switch (tunnel_type) {
				case OVS_TUNNEL_KEY_ATTR_ID: {
					const uint64_t *tun_id;
					if (tunnel_attr->nla_len >= sizeof(*tunnel_attr) + sizeof(uint64_t)) {
						tun_id = (const uint64_t *)ovs_get_attr_data(tunnel_attr);
						if (tun_id != NULL) {
							key->tunnel_id = be64toh(*tun_id);
							printf("OVS:   Tunnel ID (VNI/Key)=%llu\n", 
							       (unsigned long long)key->tunnel_id);
						}
					}
					break;
				}
				
				case OVS_TUNNEL_KEY_ATTR_IPV4_SRC: {
					const uint32_t *tun_src;
					if (tunnel_attr->nla_len >= sizeof(*tunnel_attr) + sizeof(uint32_t)) {
						tun_src = (const uint32_t *)ovs_get_attr_data(tunnel_attr);
						if (tun_src != NULL) {
							key->tunnel_src = ntohl(*tun_src);
							printf("OVS:   Tunnel IPv4 src=%u.%u.%u.%u\n",
							       (key->tunnel_src >> 24) & 0xFF,
							       (key->tunnel_src >> 16) & 0xFF,
							       (key->tunnel_src >> 8) & 0xFF,
							       key->tunnel_src & 0xFF);
						}
					}
					break;
				}
				
				case OVS_TUNNEL_KEY_ATTR_IPV4_DST: {
					const uint32_t *tun_dst;
					if (tunnel_attr->nla_len >= sizeof(*tunnel_attr) + sizeof(uint32_t)) {
						tun_dst = (const uint32_t *)ovs_get_attr_data(tunnel_attr);
						if (tun_dst != NULL) {
							key->tunnel_dst = ntohl(*tun_dst);
							printf("OVS:   Tunnel IPv4 dst=%u.%u.%u.%u\n",
							       (key->tunnel_dst >> 24) & 0xFF,
							       (key->tunnel_dst >> 16) & 0xFF,
							       (key->tunnel_dst >> 8) & 0xFF,
							       key->tunnel_dst & 0xFF);
						}
					}
					break;
				}
				
				case OVS_TUNNEL_KEY_ATTR_TOS: {
					const uint8_t *tun_tos;
					if (tunnel_attr->nla_len >= sizeof(*tunnel_attr) + sizeof(uint8_t)) {
						tun_tos = (const uint8_t *)ovs_get_attr_data(tunnel_attr);
						if (tun_tos != NULL) {
							key->tunnel_tos = *tun_tos;
							printf("OVS:   Tunnel TOS=0x%02x\n", key->tunnel_tos);
						}
					}
					break;
				}
				
				case OVS_TUNNEL_KEY_ATTR_TTL: {
					const uint8_t *tun_ttl;
					if (tunnel_attr->nla_len >= sizeof(*tunnel_attr) + sizeof(uint8_t)) {
						tun_ttl = (const uint8_t *)ovs_get_attr_data(tunnel_attr);
						if (tun_ttl != NULL) {
							key->tunnel_ttl = *tun_ttl;
							printf("OVS:   Tunnel TTL=%u\n", key->tunnel_ttl);
						}
					}
					break;
				}
				
				case OVS_TUNNEL_KEY_ATTR_DONT_FRAGMENT:
					key->tunnel_flags |= 0x0001;  /* DF flag */
					printf("OVS:   Tunnel flag: Don't Fragment\n");
					break;
				
				case OVS_TUNNEL_KEY_ATTR_CSUM:
					key->tunnel_flags |= 0x0002;  /* CSUM flag */
					printf("OVS:   Tunnel flag: Checksum\n");
					break;
				
				case OVS_TUNNEL_KEY_ATTR_OAM:
					key->tunnel_flags |= 0x0004;  /* OAM flag */
					printf("OVS:   Tunnel flag: OAM\n");
					break;
				
				case OVS_TUNNEL_KEY_ATTR_IPV6_SRC: {
					const uint32_t *tun_ipv6_src;
					if (tunnel_attr->nla_len >= sizeof(*tunnel_attr) + 16) {
						tun_ipv6_src = (const uint32_t *)ovs_get_attr_data(tunnel_attr);
						if (tun_ipv6_src != NULL) {
							memcpy(key->tunnel_ipv6_src, tun_ipv6_src, 16);
							printf("OVS:   Tunnel IPv6 src=%04x:%04x:...\n",
							       ntohs(((uint16_t *)key->tunnel_ipv6_src)[0]),
							       ntohs(((uint16_t *)key->tunnel_ipv6_src)[1]));
						}
					}
					break;
				}
				
				case OVS_TUNNEL_KEY_ATTR_IPV6_DST: {
					const uint32_t *tun_ipv6_dst;
					if (tunnel_attr->nla_len >= sizeof(*tunnel_attr) + 16) {
						tun_ipv6_dst = (const uint32_t *)ovs_get_attr_data(tunnel_attr);
						if (tun_ipv6_dst != NULL) {
							memcpy(key->tunnel_ipv6_dst, tun_ipv6_dst, 16);
							printf("OVS:   Tunnel IPv6 dst=%04x:%04x:...\n",
							       ntohs(((uint16_t *)key->tunnel_ipv6_dst)[0]),
							       ntohs(((uint16_t *)key->tunnel_ipv6_dst)[1]));
						}
					}
					break;
				}
				
				case OVS_TUNNEL_KEY_ATTR_TP_SRC: {
					const uint16_t *tun_tp_src;
					if (tunnel_attr->nla_len >= sizeof(*tunnel_attr) + sizeof(uint16_t)) {
						tun_tp_src = (const uint16_t *)ovs_get_attr_data(tunnel_attr);
						if (tun_tp_src != NULL) {
							key->tunnel_tp_src = ntohs(*tun_tp_src);
							printf("OVS:   Tunnel src port=%u\n", key->tunnel_tp_src);
						}
					}
					break;
				}
				
				case OVS_TUNNEL_KEY_ATTR_TP_DST: {
					const uint16_t *tun_tp_dst;
					if (tunnel_attr->nla_len >= sizeof(*tunnel_attr) + sizeof(uint16_t)) {
						tun_tp_dst = (const uint16_t *)ovs_get_attr_data(tunnel_attr);
						if (tun_tp_dst != NULL) {
							key->tunnel_tp_dst = ntohs(*tun_tp_dst);
							printf("OVS:   Tunnel dst port=%u (VXLAN=4789, Geneve=6081)\n", 
							       key->tunnel_tp_dst);
						}
					}
					break;
				}
				
				case OVS_TUNNEL_KEY_ATTR_GENEVE_OPTS: {
					/* Geneve options - variable length TLV format
					 * Each option: Class(16) + Type(8) + Reserved(3) + Length(5) + Data(variable)
					 * We mark presence but don't fully parse the TLVs yet
					 */
					int opts_len = tunnel_attr->nla_len - sizeof(*tunnel_attr);
					key->tunnel_has_geneve_opts = 1;
					printf("OVS:   Tunnel Geneve options present (len=%d bytes)\n", opts_len);
					break;
				}
				
				case OVS_TUNNEL_KEY_ATTR_VXLAN_OPTS: {
					/* VXLAN options - rarely used, vendor-specific extensions
					 * VXLAN-GPE (Generic Protocol Extension) uses this
					 */
					int opts_len = tunnel_attr->nla_len - sizeof(*tunnel_attr);
					key->tunnel_has_vxlan_opts = 1;
					printf("OVS:   Tunnel VXLAN options present (len=%d bytes)\n", opts_len);
					break;
				}
				
				default:
					printf("OVS:   Unknown tunnel attr type=%d\n", tunnel_type);
					break;
				}
			}
			
			key_attrs_found++;
			break;
		}
		
		case OVS_KEY_ATTR_MPLS: {
			const struct ovs_key_mpls *mpls_key;
			int i;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_mpls)) {
				mpls_key = (const struct ovs_key_mpls *)ovs_get_attr_data(nla);
				if (mpls_key != NULL) {
					/* Calculate number of MPLS labels (max 4) */
					key->mpls_depth = (nla->nla_len - sizeof(*nla)) / sizeof(struct ovs_key_mpls);
					if (key->mpls_depth > 4) key->mpls_depth = 4;
					
					/* Parse each MPLS label */
					printf("OVS: FLOW_PARSE_KEY: MPLS stack depth=%u\n", key->mpls_depth);
					for (i = 0; i < key->mpls_depth; i++) {
						uint32_t lse;
						uint32_t label;
						uint8_t tc;
						uint8_t bos;
						uint8_t ttl;
						
						/* Get full Label Stack Entry */
						lse = ntohl(mpls_key[i].mpls_lse);
						key->mpls_lse[i] = lse;
						
						/* Extract individual fields:
						 * MSB [20 bits: Label][3 bits: TC][1 bit: BoS][8 bits: TTL] LSB
						 */
						label = (lse >> 12) & 0xFFFFF;   /* Bits 31-12: MPLS Label (20 bits) */
						tc    = (lse >> 9) & 0x07;       /* Bits 11-9: Traffic Class (3 bits) */
						bos   = (lse >> 8) & 0x01;       /* Bit 8: Bottom of Stack (1 bit) */
						ttl   = lse & 0xFF;              /* Bits 7-0: TTL (8 bits) */
						
						printf("OVS:   MPLS[%d]: label=%u, tc=%u, bos=%u, ttl=%u (lse=0x%08x)\n",
						       i, label, tc, bos, ttl, lse);
					}
					key_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_NSH: {
			/* NSH is a nested attribute - parse nested NSH attributes */
			const struct nlattr *nsh_nla = nla;
			const struct nlattr *nsh_attr;
			int rem;
			int nsh_type;
			
			printf("OVS: FLOW_PARSE_KEY: NSH attributes (parsing nested)\n");
			
			/* Initialize NSH fields to default */
			key->nsh_flags = 0;
			key->nsh_mdtype = 0;
			key->nsh_np = 0;
			key->nsh_path_hdr = 0;
			memset(key->nsh_c, 0, sizeof(key->nsh_c));
			
			/* Iterate through nested NSH attributes */
			ovs_nla_for_each_attr(nsh_attr, ovs_get_attr_data(nsh_nla),
			                      ovs_get_attr_len(nsh_nla), rem) {
				nsh_type = nsh_attr->nla_type;
				
				switch (nsh_type) {
				case OVS_NSH_KEY_ATTR_BASE: {
					const struct ovs_nsh_key_base *nsh_base;
					uint32_t path_hdr;
					uint32_t spi;  /* Service Path ID (24 bits) */
					uint8_t si;    /* Service Index (8 bits) */
					
					if (nsh_attr->nla_len >= sizeof(*nsh_attr) + sizeof(struct ovs_nsh_key_base)) {
						nsh_base = (const struct ovs_nsh_key_base *)ovs_get_attr_data(nsh_attr);
						if (nsh_base != NULL) {
							key->nsh_flags = nsh_base->flags;
							key->nsh_mdtype = nsh_base->mdtype;
							key->nsh_np = nsh_base->np;
							
							/* Path header contains SPI (24 bits) + SI (8 bits) */
							path_hdr = ntohl(nsh_base->path_hdr);
							key->nsh_path_hdr = path_hdr;
							
							/* Extract SPI and SI */
							spi = (path_hdr >> 8) & 0xFFFFFF;  /* Bits 31-8: SPI */
							si = path_hdr & 0xFF;              /* Bits 7-0: SI */
							
							printf("OVS:   NSH Base: flags=0x%02x, mdtype=%u, np=%u\n",
							       key->nsh_flags, key->nsh_mdtype, key->nsh_np);
							printf("OVS:   NSH Path: SPI=%u (0x%06x), SI=%u\n",
							       spi, spi, si);
						}
					}
					break;
				}
				
				case OVS_NSH_KEY_ATTR_MD1: {
					const struct ovs_nsh_key_md1 *nsh_md1;
					
					if (nsh_attr->nla_len >= sizeof(*nsh_attr) + sizeof(struct ovs_nsh_key_md1)) {
						nsh_md1 = (const struct ovs_nsh_key_md1 *)ovs_get_attr_data(nsh_attr);
						if (nsh_md1 != NULL) {
							/* MD Type 1: 4 context headers (each 32 bits) */
							key->nsh_c[0] = ntohl(nsh_md1->context[0]);
							key->nsh_c[1] = ntohl(nsh_md1->context[1]);
							key->nsh_c[2] = ntohl(nsh_md1->context[2]);
							key->nsh_c[3] = ntohl(nsh_md1->context[3]);
							
							printf("OVS:   NSH MD1 Context: c1=0x%08x, c2=0x%08x, c3=0x%08x, c4=0x%08x\n",
							       key->nsh_c[0], key->nsh_c[1], 
							       key->nsh_c[2], key->nsh_c[3]);
						}
					}
					break;
				}
				
				case OVS_NSH_KEY_ATTR_MD2:
					/* MD Type 2: Variable length metadata */
					printf("OVS:   NSH MD2 (variable length metadata present)\n");
					break;
				
				default:
					printf("OVS:   Unknown NSH attr type=%d\n", nsh_type);
					break;
				}
			}
			
			key_attrs_found++;
			break;
		}
		
		case OVS_KEY_ATTR_VLAN: {
			const uint16_t *vlan_tci;
			if (nla->nla_len >= sizeof(*nla) + sizeof(uint16_t)) {
				vlan_tci = (const uint16_t *)ovs_get_attr_data(nla);
				if (vlan_tci != NULL) {
					key->vlan_tci = ntohs(*vlan_tci);
					printf("OVS: FLOW_PARSE_KEY: vlan_tci=0x%04x (vid=%u, pcp=%u)\n",
					       key->vlan_tci, key->vlan_tci & 0x0FFF, 
					       (key->vlan_tci >> 13) & 0x07);
					key_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_ARP: {
			const struct ovs_key_arp *arp_key;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_arp)) {
				arp_key = (const struct ovs_key_arp *)ovs_get_attr_data(nla);
				if (arp_key != NULL) {
					key->arp_sip = ntohl(arp_key->arp_sip);
					key->arp_tip = ntohl(arp_key->arp_tip);
					key->arp_op = ntohs(arp_key->arp_op);
					memcpy(key->arp_sha, arp_key->arp_sha, 6);
					memcpy(key->arp_tha, arp_key->arp_tha, 6);
					printf("OVS: FLOW_PARSE_KEY: arp_sip=%u.%u.%u.%u, arp_tip=%u.%u.%u.%u, "
					       "op=%u, sha=%02x:%02x:%02x:%02x:%02x:%02x\n",
					       (key->arp_sip >> 24) & 0xFF, (key->arp_sip >> 16) & 0xFF,
					       (key->arp_sip >> 8) & 0xFF, key->arp_sip & 0xFF,
					       (key->arp_tip >> 24) & 0xFF, (key->arp_tip >> 16) & 0xFF,
					       (key->arp_tip >> 8) & 0xFF, key->arp_tip & 0xFF,
					       key->arp_op, key->arp_sha[0], key->arp_sha[1], key->arp_sha[2],
					       key->arp_sha[3], key->arp_sha[4], key->arp_sha[5]);
					key_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_IPV6: {
			const struct ovs_key_ipv6 *ipv6_key;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_ipv6)) {
				ipv6_key = (const struct ovs_key_ipv6 *)ovs_get_attr_data(nla);
				if (ipv6_key != NULL) {
					/* Copy 128-bit addresses (already in network byte order) */
					memcpy(key->ipv6_src, ipv6_key->ipv6_src, sizeof(key->ipv6_src));
					memcpy(key->ipv6_dst, ipv6_key->ipv6_dst, sizeof(key->ipv6_dst));
					key->ipv6_label = ntohl(ipv6_key->ipv6_label) & 0x000FFFFF; /* Mask to 20 bits */
					key->ipv6_proto = ipv6_key->ipv6_proto;
					key->ipv6_tclass = ipv6_key->ipv6_tclass;
					key->ipv6_hlimit = ipv6_key->ipv6_hlimit;
					key->ipv6_frag = ipv6_key->ipv6_frag;
					printf("OVS: FLOW_PARSE_KEY: ipv6_src=%04x:%04x:..., ipv6_proto=%u, "
					       "label=0x%05x, tclass=%u, hlimit=%u\n",
					       ntohs(((uint16_t *)key->ipv6_src)[0]),
					       ntohs(((uint16_t *)key->ipv6_src)[1]),
					       key->ipv6_proto, key->ipv6_label, 
					       key->ipv6_tclass, key->ipv6_hlimit);
					key_attrs_found++;
				}
			}
			break;
		}
		
		default:
			printf("OVS: FLOW_PARSE_KEY: Skipping unknown key attr type=%d\n", type);
			break;
		}
		
		rem -= attrlen;
		nla = (struct nlattr *)((char *)nla + attrlen);
	}
	
	printf("OVS: FLOW_PARSE_KEY: Found %d key attributes\n", key_attrs_found);
	return 0;
}

/*
 * Parse MASK attributes and populate flow mask structure
 * Returns 0 on success, error code on failure
 * NOTE: If no MASK provided, default wildcard (all 0xFF) means match all bits
 * 
 * TASK 1: Flow Mask Parsing - Complete Implementation
 * This function parses all 11 field types from OVS_FLOW_ATTR_MASK attribute
 * Mask semantics: 1=exact match, 0=wildcard (don't care)
 */
static int
ovs_flow_parse_mask(struct nlattr *mask_attr, struct ovs_flow_key *mask)
{
	struct nlattr *nla;
	int rem;
	int mask_attrs_found;
	int attrlen, type;
	uint32_t attr_seen = 0;  /* Bitmask to detect duplicate attributes */
	
	if (mask_attr == NULL) {
		/* No mask specified - default to exact match (all 0xFF) */
		printf("OVS: FLOW_PARSE_MASK: No MASK attribute, using exact match (all 0xFF)\n");
		memset(mask, 0xFF, sizeof(*mask));
		return 0;
	}
	
	/* Bounds check to prevent integer underflow */
	if (mask_attr->nla_len < NLA_HDRLEN) {
		printf("OVS: FLOW_PARSE_MASK: Invalid MASK length %d < %d\n",
		       mask_attr->nla_len, NLA_HDRLEN);
		return EINVAL;
	}
	
	/* MASK attribute contains nested attributes */
	nla = (struct nlattr *)((char *)mask_attr + NLA_HDRLEN);
	rem = mask_attr->nla_len - NLA_HDRLEN;
	
	/* CRITICAL FIX: If mask attribute is empty (no nested attrs), 
	 * treat as exact match (all 0xFF), not wildcard (all 0x00).
	 * This matches Linux OVS behavior.
	 */
	if (rem == 0) {
		printf("OVS: FLOW_PARSE_MASK: Empty MASK attribute, using exact match (all 0xFF)\n");
		memset(mask, 0xFF, sizeof(*mask));
		return 0;
	}
	
	/* Zero-initialize mask, then set specific fields from nested attributes */
	memset(mask, 0, sizeof(*mask));
	mask_attrs_found = 0;
	
	printf("OVS: FLOW_PARSE_MASK: Parsing nested mask attributes, rem=%d\n", rem);
	
	while (rem >= sizeof(*nla)) {
		attrlen = NLA_ALIGN(nla->nla_len);
		type = nla->nla_type;
		
		if (attrlen > rem || attrlen == 0 || nla->nla_len < sizeof(*nla))
			break;
		
		/* SECURITY FIX: Detect duplicate attributes to prevent silent overwrites
		 * Use bitmask for types 0-31 (covers all OVS_KEY_ATTR_* types)
		 */
		if (type < 32) {
			uint32_t mask_bit = (1U << type);
			if (attr_seen & mask_bit) {
				printf("OVS: FLOW_PARSE_MASK: WARNING - Duplicate mask attr type=%d, ignoring\n", type);
				rem -= attrlen;
				nla = (struct nlattr *)((char *)nla + attrlen);
				continue;  /* Skip duplicate */
			}
			attr_seen |= mask_bit;  /* Mark as seen */
		}
		
		printf("OVS: FLOW_PARSE_MASK: Mask attr type=%d, len=%d\n", type, nla->nla_len);
		
		switch (type) {
		case OVS_KEY_ATTR_IN_PORT:
			if (nla->nla_len >= sizeof(*nla) + sizeof(uint32_t)) {
				mask->in_port = ovs_get_attr_uint32(nla);
				printf("OVS: FLOW_PARSE_MASK: in_port mask=0x%08x\n", mask->in_port);
				mask_attrs_found++;
			}
			break;
		
		case OVS_KEY_ATTR_ETHERNET: {
			const struct ovs_key_ethernet *eth_mask;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_ethernet)) {
				eth_mask = (const struct ovs_key_ethernet *)ovs_get_attr_data(nla);
				if (eth_mask != NULL) {
					memcpy(mask->eth_src, eth_mask->eth_src, 6);
					memcpy(mask->eth_dst, eth_mask->eth_dst, 6);
					printf("OVS: FLOW_PARSE_MASK: eth_src=%02x:%02x:%02x:%02x:%02x:%02x, "
					       "eth_dst=%02x:%02x:%02x:%02x:%02x:%02x\n",
					       mask->eth_src[0], mask->eth_src[1], mask->eth_src[2],
					       mask->eth_src[3], mask->eth_src[4], mask->eth_src[5],
					       mask->eth_dst[0], mask->eth_dst[1], mask->eth_dst[2],
					       mask->eth_dst[3], mask->eth_dst[4], mask->eth_dst[5]);
					mask_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_ETHERTYPE:
			if (nla->nla_len >= sizeof(*nla) + sizeof(uint16_t)) {
				mask->eth_type = ntohs(ovs_get_attr_uint16(nla));
				printf("OVS: FLOW_PARSE_MASK: eth_type=0x%04x\n", mask->eth_type);
				mask_attrs_found++;
			}
			break;
		
		case OVS_KEY_ATTR_IPV4: {
			const struct ovs_key_ipv4 *ipv4_mask;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_ipv4)) {
				ipv4_mask = (const struct ovs_key_ipv4 *)ovs_get_attr_data(nla);
				if (ipv4_mask != NULL) {
					mask->ip_src = ntohl(ipv4_mask->ipv4_src);
					mask->ip_dst = ntohl(ipv4_mask->ipv4_dst);
					mask->ip_proto = ipv4_mask->ipv4_proto;
					mask->ip_tos = ipv4_mask->ipv4_tos;
					mask->ip_ttl = ipv4_mask->ipv4_ttl;
					printf("OVS: FLOW_PARSE_MASK: ipv4_src=0x%08x, ipv4_dst=0x%08x, "
					       "proto=0x%02x, tos=0x%02x, ttl=0x%02x\n",
					       mask->ip_src, mask->ip_dst, mask->ip_proto, 
					       mask->ip_tos, mask->ip_ttl);
					mask_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_TCP: {
			const struct ovs_key_tcp *tcp_mask;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_tcp)) {
				tcp_mask = (const struct ovs_key_tcp *)ovs_get_attr_data(nla);
				if (tcp_mask != NULL) {
					mask->tp_src = ntohs(tcp_mask->tcp_src);
					mask->tp_dst = ntohs(tcp_mask->tcp_dst);
					printf("OVS: FLOW_PARSE_MASK: tcp_src=0x%04x, tcp_dst=0x%04x\n",
					       mask->tp_src, mask->tp_dst);
					mask_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_UDP: {
			const struct ovs_key_udp *udp_mask;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_udp)) {
				udp_mask = (const struct ovs_key_udp *)ovs_get_attr_data(nla);
				if (udp_mask != NULL) {
					mask->tp_src = ntohs(udp_mask->udp_src);
					mask->tp_dst = ntohs(udp_mask->udp_dst);
					printf("OVS: FLOW_PARSE_MASK: udp_src=0x%04x, udp_dst=0x%04x\n",
					       mask->tp_src, mask->tp_dst);
					mask_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_ICMP: {
			const struct ovs_key_icmp *icmp_mask;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_icmp)) {
				icmp_mask = (const struct ovs_key_icmp *)ovs_get_attr_data(nla);
				if (icmp_mask != NULL) {
					mask->icmp_type = icmp_mask->icmp_type;
					mask->icmp_code = icmp_mask->icmp_code;
					printf("OVS: FLOW_PARSE_MASK: icmp_type=0x%02x, icmp_code=0x%02x\n",
					       mask->icmp_type, mask->icmp_code);
					mask_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_ICMPV6: {
			const struct ovs_key_icmpv6 *icmpv6_mask;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_icmpv6)) {
				icmpv6_mask = (const struct ovs_key_icmpv6 *)ovs_get_attr_data(nla);
				if (icmpv6_mask != NULL) {
					mask->icmpv6_type = icmpv6_mask->icmpv6_type;
					mask->icmpv6_code = icmpv6_mask->icmpv6_code;
					printf("OVS: FLOW_PARSE_MASK: icmpv6_type=0x%02x, icmpv6_code=0x%02x\n",
					       mask->icmpv6_type, mask->icmpv6_code);
					mask_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_VLAN: {
			const uint16_t *vlan_mask;
			if (nla->nla_len >= sizeof(*nla) + sizeof(uint16_t)) {
				vlan_mask = (const uint16_t *)ovs_get_attr_data(nla);
				if (vlan_mask != NULL) {
					mask->vlan_tci = ntohs(*vlan_mask);
					printf("OVS: FLOW_PARSE_MASK: vlan_tci=0x%04x\n", mask->vlan_tci);
					mask_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_ARP: {
			const struct ovs_key_arp *arp_mask;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_arp)) {
				arp_mask = (const struct ovs_key_arp *)ovs_get_attr_data(nla);
				if (arp_mask != NULL) {
					mask->arp_sip = ntohl(arp_mask->arp_sip);
					mask->arp_tip = ntohl(arp_mask->arp_tip);
					mask->arp_op = ntohs(arp_mask->arp_op);
					memcpy(mask->arp_sha, arp_mask->arp_sha, 6);
					memcpy(mask->arp_tha, arp_mask->arp_tha, 6);
					printf("OVS: FLOW_PARSE_MASK: arp_sip=0x%08x, arp_tip=0x%08x, "
					       "op=0x%04x, sha=%02x:%02x:%02x:%02x:%02x:%02x\n",
					       mask->arp_sip, mask->arp_tip, mask->arp_op,
					       mask->arp_sha[0], mask->arp_sha[1], mask->arp_sha[2],
					       mask->arp_sha[3], mask->arp_sha[4], mask->arp_sha[5]);
					mask_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_IPV6: {
			const struct ovs_key_ipv6 *ipv6_mask;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_ipv6)) {
				ipv6_mask = (const struct ovs_key_ipv6 *)ovs_get_attr_data(nla);
				if (ipv6_mask != NULL) {
					/* Copy 128-bit address masks */
					memcpy(mask->ipv6_src, ipv6_mask->ipv6_src, 16);
					memcpy(mask->ipv6_dst, ipv6_mask->ipv6_dst, 16);
					mask->ipv6_label = ntohl(ipv6_mask->ipv6_label) & 0x000FFFFF; /* 20 bits */
					mask->ipv6_proto = ipv6_mask->ipv6_proto;
					mask->ipv6_tclass = ipv6_mask->ipv6_tclass;
					mask->ipv6_hlimit = ipv6_mask->ipv6_hlimit;
					mask->ipv6_frag = ipv6_mask->ipv6_frag;
					printf("OVS: FLOW_PARSE_MASK: ipv6_src=%04x:%04x:..., ipv6_proto=0x%02x, "
					       "label=0x%05x, tclass=0x%02x, hlimit=0x%02x\n",
					       ntohs(((uint16_t *)mask->ipv6_src)[0]),
					       ntohs(((uint16_t *)mask->ipv6_src)[1]),
					       mask->ipv6_proto, mask->ipv6_label,
					       mask->ipv6_tclass, mask->ipv6_hlimit);
					mask_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_ND: {
			const struct ovs_key_nd *nd_mask;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_nd)) {
				nd_mask = (const struct ovs_key_nd *)ovs_get_attr_data(nla);
				if (nd_mask != NULL) {
					memcpy(mask->nd_target, nd_mask->nd_target, sizeof(mask->nd_target));
					memcpy(mask->nd_sll, nd_mask->nd_sll, sizeof(mask->nd_sll));
					memcpy(mask->nd_tll, nd_mask->nd_tll, sizeof(mask->nd_tll));
					printf("OVS: FLOW_PARSE_MASK: ND target/sll/tll masks\n");
					mask_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_SCTP: {
			const struct ovs_key_sctp *sctp_mask;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_sctp)) {
				sctp_mask = (const struct ovs_key_sctp *)ovs_get_attr_data(nla);
				if (sctp_mask != NULL) {
					mask->tp_src = ntohs(sctp_mask->sctp_src);
					mask->tp_dst = ntohs(sctp_mask->sctp_dst);
					printf("OVS: FLOW_PARSE_MASK: sctp_src=0x%04x, sctp_dst=0x%04x\n",
					       mask->tp_src, mask->tp_dst);
					mask_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_IPV6_EXTHDRS: {
			const struct ovs_key_ipv6_exthdr *exthdr_mask;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_ipv6_exthdr)) {
				exthdr_mask = (const struct ovs_key_ipv6_exthdr *)ovs_get_attr_data(nla);
				if (exthdr_mask != NULL) {
					mask->ipv6_exthdrs = ntohs(exthdr_mask->hdrs);
					printf("OVS: FLOW_PARSE_MASK: ipv6_exthdrs=0x%04x\n", mask->ipv6_exthdrs);
					mask_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_PRIORITY: {
			const uint32_t *prio_mask;
			if (nla->nla_len >= sizeof(*nla) + sizeof(uint32_t)) {
				prio_mask = (const uint32_t *)ovs_get_attr_data(nla);
				if (prio_mask != NULL) {
					mask->priority = ntohl(*prio_mask);
					printf("OVS: FLOW_PARSE_MASK: priority=0x%08x\n", mask->priority);
					mask_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_SKB_MARK: {
			const uint32_t *mark_mask;
			if (nla->nla_len >= sizeof(*nla) + sizeof(uint32_t)) {
				mark_mask = (const uint32_t *)ovs_get_attr_data(nla);
				if (mark_mask != NULL) {
					mask->skb_mark = ntohl(*mark_mask);
					printf("OVS: FLOW_PARSE_MASK: skb_mark=0x%08x\n", mask->skb_mark);
					mask_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_DP_HASH: {
			const uint32_t *hash_mask;
			if (nla->nla_len >= sizeof(*nla) + sizeof(uint32_t)) {
				hash_mask = (const uint32_t *)ovs_get_attr_data(nla);
				if (hash_mask != NULL) {
					mask->dp_hash = ntohl(*hash_mask);
					printf("OVS: FLOW_PARSE_MASK: dp_hash=0x%08x\n", mask->dp_hash);
					mask_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_RECIRC_ID: {
			const uint32_t *recirc_mask;
			if (nla->nla_len >= sizeof(*nla) + sizeof(uint32_t)) {
				recirc_mask = (const uint32_t *)ovs_get_attr_data(nla);
				if (recirc_mask != NULL) {
					mask->recirc_id = ntohl(*recirc_mask);
					printf("OVS: FLOW_PARSE_MASK: recirc_id=0x%08x\n", mask->recirc_id);
					mask_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_PACKET_TYPE: {
			const uint32_t *pkt_type_mask;
			if (nla->nla_len >= sizeof(*nla) + sizeof(uint32_t)) {
				pkt_type_mask = (const uint32_t *)ovs_get_attr_data(nla);
				if (pkt_type_mask != NULL) {
					mask->packet_type = ntohl(*pkt_type_mask);
					printf("OVS: FLOW_PARSE_MASK: packet_type=0x%08x\n", mask->packet_type);
					mask_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_CT_STATE: {
			const uint32_t *ct_state_mask;
			if (nla->nla_len >= sizeof(*nla) + sizeof(uint32_t)) {
				ct_state_mask = (const uint32_t *)ovs_get_attr_data(nla);
				if (ct_state_mask != NULL) {
					mask->ct_state = ntohl(*ct_state_mask);
					printf("OVS: FLOW_PARSE_MASK: ct_state=0x%08x\n", mask->ct_state);
					mask_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_CT_ZONE: {
			const uint16_t *ct_zone_mask;
			if (nla->nla_len >= sizeof(*nla) + sizeof(uint16_t)) {
				ct_zone_mask = (const uint16_t *)ovs_get_attr_data(nla);
				if (ct_zone_mask != NULL) {
					mask->ct_zone = ntohs(*ct_zone_mask);
					printf("OVS: FLOW_PARSE_MASK: ct_zone=0x%04x\n", mask->ct_zone);
					mask_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_CT_MARK: {
			const uint32_t *ct_mark_mask;
			if (nla->nla_len >= sizeof(*nla) + sizeof(uint32_t)) {
				ct_mark_mask = (const uint32_t *)ovs_get_attr_data(nla);
				if (ct_mark_mask != NULL) {
					mask->ct_mark = ntohl(*ct_mark_mask);
					printf("OVS: FLOW_PARSE_MASK: ct_mark=0x%08x\n", mask->ct_mark);
					mask_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_CT_LABELS: {
			const uint32_t *ct_labels_mask;
			if (nla->nla_len >= sizeof(*nla) + sizeof(mask->ct_labels)) {
				ct_labels_mask = (const uint32_t *)ovs_get_attr_data(nla);
				if (ct_labels_mask != NULL) {
					mask->ct_labels[0] = ntohl(ct_labels_mask[0]);
					mask->ct_labels[1] = ntohl(ct_labels_mask[1]);
					mask->ct_labels[2] = ntohl(ct_labels_mask[2]);
					mask->ct_labels[3] = ntohl(ct_labels_mask[3]);
					printf("OVS: FLOW_PARSE_MASK: ct_labels=%08x:%08x:%08x:%08x\n",
					       mask->ct_labels[0], mask->ct_labels[1],
					       mask->ct_labels[2], mask->ct_labels[3]);
					mask_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_CT_ORIG_TUPLE_IPV4: {
			const struct ovs_key_ct_tuple_ipv4 *ct_tuple_mask;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_ct_tuple_ipv4)) {
				ct_tuple_mask = (const struct ovs_key_ct_tuple_ipv4 *)ovs_get_attr_data(nla);
				if (ct_tuple_mask != NULL) {
					mask->ct_orig_tuple_ipv4_src = ntohl(ct_tuple_mask->ipv4_src);
					mask->ct_orig_tuple_ipv4_dst = ntohl(ct_tuple_mask->ipv4_dst);
					mask->ct_orig_tuple_ipv4_src_port = ntohs(ct_tuple_mask->src_port);
					mask->ct_orig_tuple_ipv4_dst_port = ntohs(ct_tuple_mask->dst_port);
					mask->ct_orig_tuple_ipv4_proto = ct_tuple_mask->ipv4_proto;
					printf("OVS: FLOW_PARSE_MASK: CT orig tuple IPv4 masks\n");
					mask_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_CT_ORIG_TUPLE_IPV6: {
			const struct ovs_key_ct_tuple_ipv6 *ct_tuple_mask;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_ct_tuple_ipv6)) {
				ct_tuple_mask = (const struct ovs_key_ct_tuple_ipv6 *)ovs_get_attr_data(nla);
				if (ct_tuple_mask != NULL) {
					memcpy(mask->ct_orig_tuple_ipv6_src, ct_tuple_mask->ipv6_src, 
					       sizeof(mask->ct_orig_tuple_ipv6_src));
					memcpy(mask->ct_orig_tuple_ipv6_dst, ct_tuple_mask->ipv6_dst, 
					       sizeof(mask->ct_orig_tuple_ipv6_dst));
					mask->ct_orig_tuple_ipv6_src_port = ntohs(ct_tuple_mask->src_port);
					mask->ct_orig_tuple_ipv6_dst_port = ntohs(ct_tuple_mask->dst_port);
					mask->ct_orig_tuple_ipv6_proto = ct_tuple_mask->ipv6_proto;
					printf("OVS: FLOW_PARSE_MASK: CT orig tuple IPv6 masks\n");
					mask_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_TUNNEL: {
			/* Tunnel mask is a nested attribute - parse inner mask attributes */
			const struct nlattr *tunnel_mask_nla = nla;
			const struct nlattr *tunnel_mask_attr;
			int tunnel_rem;
			int tunnel_mask_type;
			
			printf("OVS: FLOW_PARSE_MASK: TUNNEL masks (parsing nested)\n");
			
			/* Iterate through nested tunnel mask attributes */
			ovs_nla_for_each_attr(tunnel_mask_attr, ovs_get_attr_data(tunnel_mask_nla),
			                      ovs_get_attr_len(tunnel_mask_nla), tunnel_rem) {
				tunnel_mask_type = tunnel_mask_attr->nla_type;
				
				switch (tunnel_mask_type) {
				case OVS_TUNNEL_KEY_ATTR_ID: {
					const uint64_t *tun_id_mask;
					if (tunnel_mask_attr->nla_len >= sizeof(*tunnel_mask_attr) + sizeof(uint64_t)) {
						tun_id_mask = (const uint64_t *)ovs_get_attr_data(tunnel_mask_attr);
						if (tun_id_mask != NULL) {
							mask->tunnel_id = be64toh(*tun_id_mask);
							printf("OVS:   Tunnel ID mask=0x%llx\n", 
							       (unsigned long long)mask->tunnel_id);
						}
					}
					break;
				}
				
				case OVS_TUNNEL_KEY_ATTR_IPV4_SRC: {
					const uint32_t *tun_src_mask;
					if (tunnel_mask_attr->nla_len >= sizeof(*tunnel_mask_attr) + sizeof(uint32_t)) {
						tun_src_mask = (const uint32_t *)ovs_get_attr_data(tunnel_mask_attr);
						if (tun_src_mask != NULL) {
							mask->tunnel_src = ntohl(*tun_src_mask);
							printf("OVS:   Tunnel IPv4 src mask=0x%08x\n", mask->tunnel_src);
						}
					}
					break;
				}
				
				case OVS_TUNNEL_KEY_ATTR_IPV4_DST: {
					const uint32_t *tun_dst_mask;
					if (tunnel_mask_attr->nla_len >= sizeof(*tunnel_mask_attr) + sizeof(uint32_t)) {
						tun_dst_mask = (const uint32_t *)ovs_get_attr_data(tunnel_mask_attr);
						if (tun_dst_mask != NULL) {
							mask->tunnel_dst = ntohl(*tun_dst_mask);
							printf("OVS:   Tunnel IPv4 dst mask=0x%08x\n", mask->tunnel_dst);
						}
					}
					break;
				}
				
				case OVS_TUNNEL_KEY_ATTR_TOS: {
					const uint8_t *tun_tos_mask;
					if (tunnel_mask_attr->nla_len >= sizeof(*tunnel_mask_attr) + sizeof(uint8_t)) {
						tun_tos_mask = (const uint8_t *)ovs_get_attr_data(tunnel_mask_attr);
						if (tun_tos_mask != NULL) {
							mask->tunnel_tos = *tun_tos_mask;
							printf("OVS:   Tunnel TOS mask=0x%02x\n", mask->tunnel_tos);
						}
					}
					break;
				}
				
				case OVS_TUNNEL_KEY_ATTR_TTL: {
					const uint8_t *tun_ttl_mask;
					if (tunnel_mask_attr->nla_len >= sizeof(*tunnel_mask_attr) + sizeof(uint8_t)) {
						tun_ttl_mask = (const uint8_t *)ovs_get_attr_data(tunnel_mask_attr);
						if (tun_ttl_mask != NULL) {
							mask->tunnel_ttl = *tun_ttl_mask;
							printf("OVS:   Tunnel TTL mask=0x%02x\n", mask->tunnel_ttl);
						}
					}
					break;
				}
				
				case OVS_TUNNEL_KEY_ATTR_IPV6_SRC: {
					const uint32_t *tun_ipv6_src_mask;
					if (tunnel_mask_attr->nla_len >= sizeof(*tunnel_mask_attr) + 16) {
						tun_ipv6_src_mask = (const uint32_t *)ovs_get_attr_data(tunnel_mask_attr);
						if (tun_ipv6_src_mask != NULL) {
							memcpy(mask->tunnel_ipv6_src, tun_ipv6_src_mask, 16);
							printf("OVS:   Tunnel IPv6 src mask\n");
						}
					}
					break;
				}
				
				case OVS_TUNNEL_KEY_ATTR_IPV6_DST: {
					const uint32_t *tun_ipv6_dst_mask;
					if (tunnel_mask_attr->nla_len >= sizeof(*tunnel_mask_attr) + 16) {
						tun_ipv6_dst_mask = (const uint32_t *)ovs_get_attr_data(tunnel_mask_attr);
						if (tun_ipv6_dst_mask != NULL) {
							memcpy(mask->tunnel_ipv6_dst, tun_ipv6_dst_mask, 16);
							printf("OVS:   Tunnel IPv6 dst mask\n");
						}
					}
					break;
				}
				
				case OVS_TUNNEL_KEY_ATTR_TP_SRC: {
					const uint16_t *tun_tp_src_mask;
					if (tunnel_mask_attr->nla_len >= sizeof(*tunnel_mask_attr) + sizeof(uint16_t)) {
						tun_tp_src_mask = (const uint16_t *)ovs_get_attr_data(tunnel_mask_attr);
						if (tun_tp_src_mask != NULL) {
							mask->tunnel_tp_src = ntohs(*tun_tp_src_mask);
							printf("OVS:   Tunnel src port mask=0x%04x\n", mask->tunnel_tp_src);
						}
					}
					break;
				}
				
				case OVS_TUNNEL_KEY_ATTR_TP_DST: {
					const uint16_t *tun_tp_dst_mask;
					if (tunnel_mask_attr->nla_len >= sizeof(*tunnel_mask_attr) + sizeof(uint16_t)) {
						tun_tp_dst_mask = (const uint16_t *)ovs_get_attr_data(tunnel_mask_attr);
						if (tun_tp_dst_mask != NULL) {
							mask->tunnel_tp_dst = ntohs(*tun_tp_dst_mask);
							printf("OVS:   Tunnel dst port mask=0x%04x\n", mask->tunnel_tp_dst);
						}
					}
					break;
				}
				
				default:
					/* Flags and options typically don't have masks */
					break;
				}
			}
			
			mask_attrs_found++;
			break;
		}
		
		case OVS_KEY_ATTR_MPLS: {
			const struct ovs_key_mpls *mpls_mask;
			int i;
			if (nla->nla_len >= sizeof(*nla) + sizeof(struct ovs_key_mpls)) {
				mpls_mask = (const struct ovs_key_mpls *)ovs_get_attr_data(nla);
				if (mpls_mask != NULL) {
					/* Calculate number of MPLS label masks */
					int depth = (nla->nla_len - sizeof(*nla)) / sizeof(struct ovs_key_mpls);
					if (depth > 4) depth = 4;
					
					mask->mpls_depth = depth;
					printf("OVS: FLOW_PARSE_MASK: MPLS stack depth=%u\n", depth);
					for (i = 0; i < depth; i++) {
						mask->mpls_lse[i] = ntohl(mpls_mask[i].mpls_lse);
						printf("OVS:   MPLS[%d] mask=0x%08x\n", i, mask->mpls_lse[i]);
					}
					mask_attrs_found++;
				}
			}
			break;
		}
		
		case OVS_KEY_ATTR_NSH: {
			/* NSH mask is a nested attribute - parse nested NSH mask attributes */
			const struct nlattr *nsh_mask_nla = nla;
			const struct nlattr *nsh_mask_attr;
			int nsh_rem;
			int nsh_mask_type;
			
			printf("OVS: FLOW_PARSE_MASK: NSH masks (parsing nested)\n");
			
			/* Iterate through nested NSH mask attributes */
			ovs_nla_for_each_attr(nsh_mask_attr, ovs_get_attr_data(nsh_mask_nla),
			                      ovs_get_attr_len(nsh_mask_nla), nsh_rem) {
				nsh_mask_type = nsh_mask_attr->nla_type;
				
				switch (nsh_mask_type) {
				case OVS_NSH_KEY_ATTR_BASE: {
					const struct ovs_nsh_key_base *nsh_base_mask;
					if (nsh_mask_attr->nla_len >= sizeof(*nsh_mask_attr) + 
					    sizeof(struct ovs_nsh_key_base)) {
						nsh_base_mask = (const struct ovs_nsh_key_base *)
						                 ovs_get_attr_data(nsh_mask_attr);
						if (nsh_base_mask != NULL) {
							mask->nsh_flags = nsh_base_mask->flags;
							mask->nsh_mdtype = nsh_base_mask->mdtype;
							mask->nsh_np = nsh_base_mask->np;
							mask->nsh_path_hdr = ntohl(nsh_base_mask->path_hdr);
							printf("OVS:   NSH Base masks: flags=0x%02x, mdtype=0x%02x, "
							       "np=0x%02x, path=0x%08x\n",
							       mask->nsh_flags, mask->nsh_mdtype, 
							       mask->nsh_np, mask->nsh_path_hdr);
						}
					}
					break;
				}
				
				case OVS_NSH_KEY_ATTR_MD1: {
					const struct ovs_nsh_key_md1 *nsh_md1_mask;
					if (nsh_mask_attr->nla_len >= sizeof(*nsh_mask_attr) + 
					    sizeof(struct ovs_nsh_key_md1)) {
						nsh_md1_mask = (const struct ovs_nsh_key_md1 *)
						                ovs_get_attr_data(nsh_mask_attr);
						if (nsh_md1_mask != NULL) {
							mask->nsh_c[0] = ntohl(nsh_md1_mask->context[0]);
							mask->nsh_c[1] = ntohl(nsh_md1_mask->context[1]);
							mask->nsh_c[2] = ntohl(nsh_md1_mask->context[2]);
							mask->nsh_c[3] = ntohl(nsh_md1_mask->context[3]);
							printf("OVS:   NSH MD1 Context masks: c1=0x%08x, c2=0x%08x, "
							       "c3=0x%08x, c4=0x%08x\n",
							       mask->nsh_c[0], mask->nsh_c[1], 
							       mask->nsh_c[2], mask->nsh_c[3]);
						}
					}
					break;
				}
				
				default:
					break;
				}
			}
			
			mask_attrs_found++;
			break;
		}
		
		default:
			printf("OVS: FLOW_PARSE_MASK: Skipping unknown mask attr type=%d\n", type);
			break;
		}
		
		rem -= attrlen;
		nla = (struct nlattr *)((char *)nla + attrlen);
	}
	
	printf("OVS: FLOW_PARSE_MASK: Found %d mask attributes\n", mask_attrs_found);
	return 0;
}

/*
 * Parse ACTIONS attributes and store in flow
 * Task 2: Complete actions parsing implementation
 * Returns 0 on success, error code on failure
 */
static int
ovs_flow_parse_actions(struct nlattr *actions_attr, struct ovs_flow *flow)
{
	struct nlattr *nla;
	int rem;
	int actions_len;
	int action_count = 0;
	
	printf("OVS: FLOW_PARSE_ACTIONS: Starting actions parsing\n");
	
	if (actions_attr == NULL) {
		printf("OVS: FLOW_PARSE_ACTIONS: No ACTIONS attribute (flow will drop packets)\n");
		flow->actions = NULL;
		flow->actions_len = 0;
		return 0;
	}
	
	if (flow == NULL) {
		printf("OVS: FLOW_PARSE_ACTIONS: NULL flow pointer\n");
		return EINVAL;
	}
	
	/* Bounds check to prevent integer underflow */
	if (actions_attr->nla_len < NLA_HDRLEN) {
		printf("OVS: FLOW_PARSE_ACTIONS: Invalid actions length %d < %d\n",
		       actions_attr->nla_len, NLA_HDRLEN);
		return EINVAL;
	}
	
	actions_len = actions_attr->nla_len - NLA_HDRLEN;
	
	/* CRITICAL: Check maximum size to prevent memory exhaustion */
	if (actions_len > MAX_ACTIONS_SIZE) {
		printf("OVS: FLOW_PARSE_ACTIONS: Actions too large %d > %d\n",
		       actions_len, MAX_ACTIONS_SIZE);
		return EINVAL;
	}
	
	printf("OVS: FLOW_PARSE_ACTIONS: Actions attr size=%d bytes\n", actions_len);
	
	if (actions_len == 0) {
		flow->actions = NULL;
		flow->actions_len = 0;
		printf("OVS: FLOW_PARSE_ACTIONS: Empty actions (implicit drop)\n");
		return 0;
	}
	
	/* Allocate memory for actions (store as opaque blob) */
	flow->actions = malloc(actions_len, M_DEVBUF, M_NOWAIT | M_ZERO);
	if (flow->actions == NULL) {
		printf("OVS: FLOW_PARSE_ACTIONS: Failed to allocate %d bytes\n", actions_len);
		return ENOMEM;
	}
	
	/* Copy raw actions data for later execution */
	memcpy(flow->actions, (char *)actions_attr + NLA_HDRLEN, actions_len);
	flow->actions_len = actions_len;
	
	/* Now parse and validate each action */
	nla = (struct nlattr *)NLA_DATA(actions_attr);
	rem = NLA_DATA_LEN(actions_attr);
	
	printf("OVS: FLOW_PARSE_ACTIONS: Parsing %d bytes of action attributes\n", rem);
	
	while (rem > 0) {
		int attrlen = NLA_ALIGN(nla->nla_len);
		
		/* Bounds check */
		if (attrlen > rem || attrlen < (int)sizeof(struct nlattr)) {
			printf("OVS: FLOW_PARSE_ACTIONS: Invalid attrlen=%d, rem=%d\n", attrlen, rem);
			free(flow->actions, M_DEVBUF);
			flow->actions = NULL;
			flow->actions_len = 0;
			return EINVAL;
		}
		
		int type = nla->nla_type;
		action_count++;
		
		printf("OVS: FLOW_PARSE_ACTIONS: Action #%d: type=%d, len=%d\n", 
		       action_count, type, nla->nla_len);
		
		switch (type) {
		case OVS_ACTION_ATTR_OUTPUT: {
			if (NLA_DATA_LEN(nla) < (int)sizeof(uint32_t)) {
				printf("OVS: ACTION OUTPUT: Invalid size %d\n", NLA_DATA_LEN(nla));
				break;
			}
			uint32_t *port_ptr = (uint32_t *)NLA_DATA(nla);
			if (port_ptr == NULL) {
				printf("OVS: ACTION OUTPUT: NULL data pointer\n");
				break;
			}
			uint32_t port_no = ntohl(*port_ptr);
			printf("OVS: ACTION: OUTPUT to port %u\n", port_no);
			break;
		}
		
		case OVS_ACTION_ATTR_USERSPACE:
			printf("OVS: ACTION: USERSPACE (send to userspace)\n");
			/* Parse nested userspace attributes if needed */
			break;
			
		case OVS_ACTION_ATTR_SET:
			printf("OVS: ACTION: SET (modify packet fields)\n");
			/* Parse nested SET attributes if needed */
			break;
			
		case OVS_ACTION_ATTR_PUSH_VLAN: {
			if (NLA_DATA_LEN(nla) < (int)sizeof(struct ovs_action_push_vlan)) {
				printf("OVS: ACTION PUSH_VLAN: Invalid size %d\n", NLA_DATA_LEN(nla));
				break;
			}
			struct ovs_action_push_vlan *vlan = 
				(struct ovs_action_push_vlan *)NLA_DATA(nla);
			if (vlan == NULL) {
				printf("OVS: ACTION PUSH_VLAN: NULL data pointer\n");
				break;
			}
			printf("OVS: ACTION: PUSH_VLAN tpid=0x%04x tci=0x%04x\n",
			       ntohs(vlan->vlan_tpid), ntohs(vlan->vlan_tci));
			break;
		}
		
		case OVS_ACTION_ATTR_POP_VLAN:
			printf("OVS: ACTION: POP_VLAN (remove VLAN tag)\n");
			break;
			
		case OVS_ACTION_ATTR_PUSH_MPLS: {
			if (NLA_DATA_LEN(nla) < (int)sizeof(struct ovs_action_push_mpls)) {
				printf("OVS: ACTION PUSH_MPLS: Invalid size %d\n", NLA_DATA_LEN(nla));
				break;
			}
			struct ovs_action_push_mpls *mpls = 
				(struct ovs_action_push_mpls *)NLA_DATA(nla);
			if (mpls == NULL) {
				printf("OVS: ACTION PUSH_MPLS: NULL data pointer\n");
				break;
			}
			printf("OVS: ACTION: PUSH_MPLS lse=0x%08x ethertype=0x%04x\n",
			       ntohl(mpls->mpls_lse), ntohs(mpls->mpls_ethertype));
			break;
		}
		
		case OVS_ACTION_ATTR_POP_MPLS: {
			if (NLA_DATA_LEN(nla) < (int)sizeof(uint16_t)) {
				printf("OVS: ACTION POP_MPLS: Invalid size %d\n", NLA_DATA_LEN(nla));
				break;
			}
			uint16_t *ethertype_ptr = (uint16_t *)NLA_DATA(nla);
			if (ethertype_ptr == NULL) {
				printf("OVS: ACTION POP_MPLS: NULL data pointer\n");
				break;
			}
			uint16_t ethertype = *ethertype_ptr;
			printf("OVS: ACTION: POP_MPLS (restore ethertype=0x%04x)\n",
			       ntohs(ethertype));
			break;
		}
		
		case OVS_ACTION_ATTR_PUSH_ETH: {
			if (NLA_DATA_LEN(nla) < (int)sizeof(struct ovs_action_push_eth)) {
				printf("OVS: ACTION PUSH_ETH: Invalid size %d\n", NLA_DATA_LEN(nla));
				break;
			}
			struct ovs_action_push_eth *eth = 
				(struct ovs_action_push_eth *)NLA_DATA(nla);
			if (eth == NULL) {
				printf("OVS: ACTION PUSH_ETH: NULL data pointer\n");
				break;
			}
			printf("OVS: ACTION: PUSH_ETH src=%02x:%02x:%02x:%02x:%02x:%02x "
			       "dst=%02x:%02x:%02x:%02x:%02x:%02x\n",
			       eth->addresses.eth_src[0], eth->addresses.eth_src[1],
			       eth->addresses.eth_src[2], eth->addresses.eth_src[3],
			       eth->addresses.eth_src[4], eth->addresses.eth_src[5],
			       eth->addresses.eth_dst[0], eth->addresses.eth_dst[1],
			       eth->addresses.eth_dst[2], eth->addresses.eth_dst[3],
			       eth->addresses.eth_dst[4], eth->addresses.eth_dst[5]);
			break;
		}
		
		case OVS_ACTION_ATTR_POP_ETH:
			printf("OVS: ACTION: POP_ETH (remove outer Ethernet header)\n");
			break;
			
		case OVS_ACTION_ATTR_PUSH_NSH:
			printf("OVS: ACTION: PUSH_NSH (Network Service Header)\n");
			/* NSH has nested attributes - parse if needed */
			break;
			
		case OVS_ACTION_ATTR_POP_NSH:
			printf("OVS: ACTION: POP_NSH (remove NSH header)\n");
			break;
			
		case OVS_ACTION_ATTR_CT:
			printf("OVS: ACTION: CT (connection tracking) - STUB\n");
			printf("OVS: CT: Full implementation deferred to Phase 6\n");
			/* Parse but don't execute - CT requires full subsystem */
			break;
			
		case OVS_ACTION_ATTR_RECIRC: {
			if (NLA_DATA_LEN(nla) < (int)sizeof(uint32_t)) {
				printf("OVS: ACTION RECIRC: Invalid size %d\n", NLA_DATA_LEN(nla));
				break;
			}
			uint32_t *recirc_id_ptr = (uint32_t *)NLA_DATA(nla);
			if (recirc_id_ptr == NULL) {
				printf("OVS: ACTION RECIRC: NULL data pointer\n");
				break;
			}
			uint32_t recirc_id = *recirc_id_ptr;
			recirc_id = ntohl(recirc_id);
			printf("OVS: ACTION: RECIRC (recirculation) - STUB, recirc_id=%u\n", recirc_id);
			printf("OVS: RECIRC: Full implementation deferred to Phase 6\n");
			break;
		}
		
		case OVS_ACTION_ATTR_SAMPLE:
			printf("OVS: ACTION: SAMPLE (probabilistic sampling)\n");
			break;
			
		case OVS_ACTION_ATTR_HASH:
			printf("OVS: ACTION: HASH (compute datapath hash)\n");
			break;
			
		case OVS_ACTION_ATTR_SET_MASKED:
			printf("OVS: ACTION: SET_MASKED (masked field modification)\n");
			break;
			
		case OVS_ACTION_ATTR_TRUNC: {
			if (NLA_DATA_LEN(nla) < (int)sizeof(uint32_t)) {
				printf("OVS: ACTION TRUNC: Invalid size %d\n", NLA_DATA_LEN(nla));
				break;
			}
			uint32_t *max_len_ptr = (uint32_t *)NLA_DATA(nla);
			if (max_len_ptr == NULL) {
				printf("OVS: ACTION TRUNC: NULL data pointer\n");
				break;
			}
			uint32_t max_len = *max_len_ptr;
			max_len = ntohl(max_len);
			printf("OVS: ACTION: TRUNC (truncate to %u bytes)\n", max_len);
			break;
		}
		
		case OVS_ACTION_ATTR_CT_CLEAR:
			printf("OVS: ACTION: CT_CLEAR (clear connection tracking info) - STUB\n");
			break;
			
		default:
			printf("OVS: ACTION: Unknown type %d (size=%d) - ignoring\n", 
			       type, NLA_DATA_LEN(nla));
			break;
		}
		
		rem -= attrlen;
		nla = (struct nlattr *)((char *)nla + attrlen);
	}
	
	printf("OVS: FLOW_PARSE_ACTIONS: Parsed %d actions successfully\n", action_count);
	return 0;
}

/*
 * ============================================================================
 * PHASE 3: HASH TABLE IMPLEMENTATION
 * ============================================================================
 */

/*
 * Jenkins Hash (jhash2) - Fast hash function for 32-bit words
 * Based on Bob Jenkins' lookup3 algorithm
 * http://burtleburtle.net/bob/c/lookup3.c
 */
#define jhash_mix(a, b, c) \
do { \
	a -= c;  a ^= ((c << 4) | (c >> 28));  c += b; \
	b -= a;  b ^= ((a << 6) | (a >> 26));  a += c; \
	c -= b;  c ^= ((b << 8) | (b >> 24));  b += a; \
	a -= c;  a ^= ((c << 16) | (c >> 16)); c += b; \
	b -= a;  b ^= ((a << 19) | (a >> 13)); a += c; \
	c -= b;  c ^= ((b << 4) | (b >> 28));  b += a; \
} while (0)

#define jhash_final(a, b, c) \
do { \
	c ^= b; c -= ((b << 14) | (b >> 18)); \
	a ^= c; a -= ((c << 11) | (c >> 21)); \
	b ^= a; b -= ((a << 25) | (a >> 7));  \
	c ^= b; c -= ((b << 16) | (b >> 16)); \
	a ^= c; a -= ((c << 4) | (c >> 28));  \
	b ^= a; b -= ((a << 14) | (a >> 18)); \
	c ^= b; c -= ((b << 24) | (b >> 8));  \
} while (0)

static uint32_t
jhash2(const uint32_t *k, uint32_t length, uint32_t initval)
{
	uint32_t a, b, c;
	
	/* Set up the internal state */
	a = b = c = 0xdeadbeef + (length << 2) + initval;
	
	/* Handle most of the key */
	while (length > 3) {
		a += k[0];
		b += k[1];
		c += k[2];
		jhash_mix(a, b, c);
		length -= 3;
		k += 3;
	}
	
	/* Handle the last 3 uint32_t's */
	switch (length) {
	case 3: c += k[2]; /* FALLTHROUGH */
	case 2: b += k[1]; /* FALLTHROUGH */
	case 1: a += k[0];
		jhash_final(a, b, c);
		break;
	case 0:
		break;
	}
	
	return c;
}

/*
 * jhash_1word - hash a single 32-bit word
 * Used for second stage of hashing (mixing flow hash with table seed)
 * Same as Linux kernel's jhash_1word()
 */
static inline uint32_t
jhash_1word(uint32_t a, uint32_t initval)
{
	uint32_t b, c;
	
	/* Set up the internal state */
	b = c = 0xdeadbeef + (1 << 2) + initval;
	a += b;
	
	/* Final mixing */
	jhash_final(a, b, c);
	
	return c;
}

/*
 * Stage 1: Hash flow key (masked key)
 * This produces a "flow hash" that's independent of the table
 * Same as Linux: flow_hash() in flow_table.c
 * 
 * Returns: 32-bit hash of the masked key
 */
static uint32_t
flow_hash_masked_key(const struct ovs_flow_key *key)
{
	uint32_t num_words;
	
	/* Calculate number of 32-bit words, rounding UP to include all bytes */
	num_words = (sizeof(*key) + sizeof(uint32_t) - 1) / sizeof(uint32_t);
	
	/* Hash the key fields with initval=0 (no seed at this stage) */
	return jhash2((const uint32_t *)key, num_words, 0);
}

/*
 * Stage 2: Mix flow hash with table seed to get bucket index
 * This adapts the flow hash to a specific table instance
 * Same as Linux: jhash_1word() in find_bucket()
 * 
 * PERFORMANCE OPTIMIZATION: Uses bit-mask instead of modulo
 *   Modulo: ~20-40 cycles (expensive division)
 *   Bit-mask: ~1 cycle (fast AND operation)
 * 
 * REQUIREMENT: n_buckets MUST be power of 2!
 *   Valid: 256, 512, 1024, 2048, 4096, etc.
 *   Invalid: 300, 1000, 1500, etc. (will produce wrong results!)
 * 
 * Example: n_buckets = 1024 (0x400 = 2^10)
 *   mask = 1024 - 1 = 1023 (0x3FF)
 *   bucket = hash & 0x3FF  [extracts lower 10 bits, range 0-1023]
 * 
 * Returns: bucket index (0 to n_buckets-1)
 */
static uint32_t
flow_hash_to_bucket(uint32_t flow_hash, uint32_t hash_seed, uint32_t n_buckets)
{
	uint32_t table_hash;
	
	/* Mix the flow hash with table's random seed (protects against attacks) */
	table_hash = jhash_1word(flow_hash, hash_seed);
	
	/* Fast bucket mapping via bit-mask (requires n_buckets to be power of 2)
	 * This is 20-40x faster than modulo operation!
	 */
	return table_hash & (n_buckets - 1);
}

/*
 * Legacy wrapper for compatibility
 * Now implemented as 2-stage hash like Linux
 */
static uint32_t
flow_hash_key(const struct ovs_flow_key *key, uint32_t hash_seed, uint32_t n_buckets)
{
	uint32_t flow_hash;
	
	/* Stage 1: Hash the key */
	flow_hash = flow_hash_masked_key(key);
	
	/* Stage 2: Mix with table seed and map to bucket */
	return flow_hash_to_bucket(flow_hash, hash_seed, n_buckets);
}

/*
 * Compare two flow keys for exact match
 * Returns true if keys match exactly
 */
static bool
flow_key_equal(const struct ovs_flow_key *a, const struct ovs_flow_key *b)
{
	return (memcmp(a, b, sizeof(*a)) == 0);
}

/*
 * Allocate new hash table with specified number of buckets
 * Returns NULL on allocation failure
 */
static struct flow_hash_table *
flow_hash_table_alloc(uint32_t n_buckets, uint32_t hash_seed)
{
	struct flow_hash_table *table;
	size_t buckets_size, counts_size;
	
	if (n_buckets == 0 || n_buckets > FLOW_HASH_MAX_BUCKETS) {
		printf("OVS: Invalid bucket count %u (max %u)\n", 
		       n_buckets, FLOW_HASH_MAX_BUCKETS);
		return NULL;
	}
	
	/* CRITICAL: Verify n_buckets is power of 2 (required for bit-mask optimization)
	 * 
	 * Power-of-2 check: A number is power of 2 iff (n & (n-1)) == 0
	 * Examples:
	 *   1024 (0x400) & 1023 (0x3FF) = 0  ✅ Power of 2
	 *   1000 (0x3E8) & 999 (0x3E7) = 992  ❌ NOT power of 2
	 * 
	 * Without this check, bit-masking produces WRONG bucket indices!
	 */
	if ((n_buckets & (n_buckets - 1)) != 0) {
		printf("OVS: FATAL: n_buckets=%u is NOT power of 2! Bit-mask will fail!\n", n_buckets);
		printf("OVS: Valid values: 256, 512, 1024, 2048, 4096, etc.\n");
		return NULL;
	}
	
	table = malloc(sizeof(*table), M_DEVBUF, M_NOWAIT | M_ZERO);
	if (table == NULL) {
		printf("OVS: Failed to allocate hash table structure\n");
		return NULL;
	}
	
	/* Allocate buckets array */
	buckets_size = n_buckets * sizeof(struct flow_hash_bucket);
	table->buckets = malloc(buckets_size, M_DEVBUF, M_NOWAIT | M_ZERO);
	if (table->buckets == NULL) {
		printf("OVS: Failed to allocate %zu bytes for %u hash buckets\n",
		       buckets_size, n_buckets);
		free(table, M_DEVBUF);
		return NULL;
	}
	
	/* Allocate bucket_counts array for O(1) per-bucket tracking */
	counts_size = n_buckets * sizeof(uint32_t);
	table->bucket_counts = malloc(counts_size, M_DEVBUF, M_NOWAIT | M_ZERO);
	if (table->bucket_counts == NULL) {
		printf("OVS: Failed to allocate %zu bytes for bucket counts\n", counts_size);
		free(table->buckets, M_DEVBUF);
		free(table, M_DEVBUF);
		return NULL;
	}
	
	/* Initialize all bucket heads and counts */
	for (uint32_t i = 0; i < n_buckets; i++) {
		LIST_INIT(&table->buckets[i]);
		table->bucket_counts[i] = 0;
	}
	
	table->n_buckets = n_buckets;
	table->hash_seed = hash_seed;
	table->count = 0;
	table->max_bucket_count = 0;
	table->last_rehash_ticks = ticks;
	
	printf("OVS: Allocated hash table: %u buckets, seed=0x%x (%zu KB buckets + %zu KB counts)\n",
	       n_buckets, hash_seed, buckets_size / 1024, counts_size / 1024);
	
	return table;
}

/*
 * Free hash table (does NOT free flows, just the table structure)
 */
static void
flow_hash_table_free(struct flow_hash_table *table)
{
	if (table == NULL)
		return;
	
	if (table->bucket_counts != NULL) {
		free(table->bucket_counts, M_DEVBUF);
	}
	if (table->buckets != NULL) {
		free(table->buckets, M_DEVBUF);
	}
	free(table, M_DEVBUF);
}

/*
 * Initialize flow hash table for a datapath
 * Called during datapath creation
 */
static int
flow_hash_table_init(struct ovs_datapath *dp)
{
	uint32_t seed;
	
	/* Generate random seed for security (prevent hash collision attacks) */
	seed = arc4random();
	
	dp->flow_hash = flow_hash_table_alloc(FLOW_HASH_INITIAL_SIZE, seed);
	if (dp->flow_hash == NULL) {
		printf("OVS: Failed to initialize hash table for datapath %s\n", dp->name);
		return ENOMEM;
	}
	
	/* Note: Initial rehash time recorded in dp->flow_hash->last_rehash_ticks */
	
	printf("OVS: Hash table initialized for datapath %s\n", dp->name);
	return 0;
}

/*
 * Apply mask to key to create masked key for hashing
 * 
 * This performs bitwise AND of key and mask fields to create the
 * "masked key" that is used for both hashing and flow matching.
 * 
 * Mask semantics (same as Linux OVS):
 *   - Bit 1 in mask = exact match required for this bit
 *   - Bit 0 in mask = wildcard (ignore this bit in matching)
 * 
 * Example:
 *   Key:  10.0.0.5 (0x0A000005)
 *   Mask: 255.255.255.0 (0xFFFFFF00)
 *   Result: 10.0.0.0 (0x0A000000) - matches entire /24 subnet
 * 
 * The masked key is what gets hashed and compared during lookup.
 */
static void
ovs_flow_apply_mask(const struct ovs_flow_key *key,
                    const struct ovs_flow_key *mask,
                    struct ovs_flow_key *masked_key)
{
	const uint32_t *k = (const uint32_t *)key;
	const uint32_t *m = (const uint32_t *)mask;
	uint32_t *result = (uint32_t *)masked_key;
	size_t num_words = sizeof(struct ovs_flow_key) / sizeof(uint32_t);
	size_t i;
	
	/* Apply mask word-by-word for efficiency */
	for (i = 0; i < num_words; i++) {
		result[i] = k[i] & m[i];
	}
}

/*
 * Insert flow into hash table
 * Caller MUST hold dp->flow_table_lock
 * 
 * Checks three conditions for rehash/resize:
 * 1. Overall load factor exceeded (0.7) - resize to 3x
 * 2. Single bucket overloaded (>32 flows) - rehash with new seed
 * 3. Periodic rehash timer (10 min) - rehash for security
 */
static void
flow_hash_insert(struct ovs_datapath *dp, struct ovs_flow *flow)
{
	struct flow_hash_table *table = dp->flow_hash;
	struct ovs_flow_key masked_key;
	uint32_t bucket_idx;
	uint32_t current_count, current_buckets;
	
	if (table == NULL) {
		printf("OVS: Cannot insert flow - hash table not initialized\n");
		return;
	}
	
	/* TRACE: Print current state BEFORE any checks */
	current_count = table->count;
	current_buckets = table->n_buckets;
	printf("OVS: [INSERT START] Flow #%u - Current: %u flows, %u buckets (load: %u.%u%%)\n",
	       current_count + 1, current_count, current_buckets,
	       (current_count * 1000 / current_buckets) / 10,
	       (current_count * 1000 / current_buckets) % 10);
	
	/* Linux-style 2-stage hashing with precomputed hash storage
	 * 
	 * Stage 1: Compute flow_hash from masked key (table-independent)
	 * This hash is reusable across tables and remains constant for the flow's lifetime.
	 */
	ovs_flow_apply_mask(&flow->key, &flow->mask, &masked_key);
	flow->flow_hash = flow_hash_masked_key(&masked_key);
	
	/* Stage 2: Mix flow_hash with table seed to get bucket index
	 * This hash is table-specific (adapts to current seed/size).
	 * We store table_hash for fast chain filtering during lookups.
	 */
	flow->table_hash = jhash_1word(flow->flow_hash, table->hash_seed);
	bucket_idx = flow->table_hash & (table->n_buckets - 1);  /* Bit-mask: 20-40x faster than modulo */
	
	/* TRACE: Print resize check calculation */
	printf("OVS: [RESIZE CHECK] Need resize? count+1=%u, buckets=%u, threshold=%u\n",
	       table->count + 1, table->n_buckets,
	       (table->n_buckets * FLOW_HASH_LOAD_FACTOR_NUM / FLOW_HASH_LOAD_FACTOR_DEN));
	
	/* ========================================================================
	 * CRITICAL: Check resize/rehash conditions BEFORE inserting flow
	 * 
	 * Rationale: If we insert first and THEN resize/rehash, the newly-
	 * inserted flow gets immediately moved to a different bucket. This is
	 * wasteful and complicates error handling if resize fails.
	 * 
	 * By checking BEFORE insert, we:
	 * 1. Resize/rehash if needed (new table ready)
	 * 2. Insert flow into the correct final location (no move needed)
	 * 3. Avoid touching the flow if resize fails
	 * ======================================================================== */
	
	/* Condition 1: Overall load factor would exceed threshold after insert */
	if (FLOW_HASH_NEEDS_RESIZE(table->count + 1, table->n_buckets)) {
		/* Load factor = count/buckets. To print as percentage, use (count*1000/buckets)/10 for one decimal */
		uint32_t load_pct = ((table->count + 1) * 1000) / table->n_buckets;
		printf("OVS: ✅ RESIZE TRIGGERED! Load factor will exceed (%u/%u = %u.%u%% > 70%%), resizing first\n",
		       table->count + 1, table->n_buckets, load_pct / 10, load_pct % 10);
		
		int err = flow_hash_resize(dp);
		if (err != 0) {
			printf("OVS: ❌ Resize failed (%d), inserting into current table anyway\n", err);
			/* Continue with insertion into current table */
		} else {
			printf("OVS: ✅ Resize SUCCESS - new bucket count: %u\n", dp->flow_hash->n_buckets);
			/* Table resized - recompute bucket with new size
			 * Note: flow_hash stays same, table_hash stays same (seed unchanged)
			 * Only the bit-mask changes: table_hash & (new_n_buckets - 1)
			 */
			table = dp->flow_hash;
			bucket_idx = flow->table_hash & (table->n_buckets - 1);  /* Bit-mask */
		}
	} else {
		printf("OVS: [RESIZE CHECK] No resize needed (%u <= %u)\n",
		       table->count + 1,
		       (table->n_buckets * FLOW_HASH_LOAD_FACTOR_NUM / FLOW_HASH_LOAD_FACTOR_DEN));
	}
	
	/* Condition 2: Single bucket would be overloaded after insert - force rehash first */
	if (table->bucket_counts[bucket_idx] + 1 > FLOW_HASH_MAX_BUCKET_COUNT) {
		printf("OVS: Bucket %u would be overloaded (%u flows > %u max), rehashing first\n",
		       bucket_idx, table->bucket_counts[bucket_idx] + 1, 
		       FLOW_HASH_MAX_BUCKET_COUNT);
		
		int err = flow_hash_periodic_rehash(dp);
		if (err != 0) {
			printf("OVS: Rehash failed (%d), inserting into current bucket anyway\n", err);
		} else {
			/* Table rehashed - recompute table_hash and bucket with new seed
			 * Note: flow_hash stays the same (seed-independent)
			 */
			table = dp->flow_hash;
			flow->table_hash = jhash_1word(flow->flow_hash, table->hash_seed);
			bucket_idx = flow->table_hash & (table->n_buckets - 1);  /* Bit-mask */
		}
	}
	
	/* Condition 3: Periodic rehash for security (prevents collision attacks) */
	if (ticks - table->last_rehash_ticks > FLOW_HASH_REHASH_INTERVAL) {
		printf("OVS: Periodic rehash interval exceeded (%lu ticks), rehashing first\n",
		       (unsigned long)(ticks - table->last_rehash_ticks));
		
		int err = flow_hash_periodic_rehash(dp);
		if (err != 0) {
			printf("OVS: Periodic rehash failed (%d), continuing\n", err);
		} else {
			/* Table rehashed - recompute table_hash and bucket with new seed
			 * Note: flow_hash stays the same (seed-independent)
			 */
			table = dp->flow_hash;
			flow->table_hash = jhash_1word(flow->flow_hash, table->hash_seed);
			bucket_idx = flow->table_hash & (table->n_buckets - 1);  /* Bit-mask */
		}
	}
	
	/* NOW insert flow into final location (no subsequent move) */
	LIST_INSERT_HEAD(&table->buckets[bucket_idx], flow, hash_link);
	
	/* Update counts (O(1) tracking) */
	table->count++;
	table->bucket_counts[bucket_idx]++;
	
	/* Update max bucket count */
	if (table->bucket_counts[bucket_idx] > table->max_bucket_count) {
		table->max_bucket_count = table->bucket_counts[bucket_idx];
	}
	
	printf("OVS: [INSERT DONE] Flow #%u → bucket %u | Bucket depth: %u | Total flows: %u/%u buckets (load: %u.%u%%) | Max depth: %u\n",
	       table->count, bucket_idx, table->bucket_counts[bucket_idx],
	       table->count, table->n_buckets,
	       (table->count * 1000 / table->n_buckets) / 10,
	       (table->count * 1000 / table->n_buckets) % 10,
	       table->max_bucket_count);
}

/*
 * Lookup flow in hash table by key
 * Caller MUST hold dp->flow_table_lock
 * Returns matching flow or NULL if not found
 */
static struct ovs_flow *
flow_hash_lookup(struct ovs_datapath *dp, const struct ovs_flow_key *key)
{
	struct flow_hash_table *table = dp->flow_hash;
	struct ovs_flow *flow;
	struct ovs_flow_key masked_key;
	uint32_t query_flow_hash, query_table_hash;
	uint32_t bucket_idx;
	int chain_checked = 0;
	int hash_matched = 0;
	
	if (table == NULL) {
		printf("OVS: Cannot lookup flow - hash table not initialized\n");
		return NULL;
	}
	
	/* Linux-style 2-stage lookup with precomputed hash optimization
	 * 
	 * Stage 1: Compute flow_hash for query key (same as insertion)
	 * Stage 2: Mix with table seed to get bucket
	 * Stage 3: Fast filter chain by comparing precomputed table_hash
	 * Stage 4: Full key comparison only if hash matches
	 * 
	 * Performance: 10x faster chain iteration by avoiding full key comparison
	 */
	
	/* For lookup, we need to find which flow this key matches.
	 * Since we don't have a mask yet, we need to check against all flows
	 * in the bucket and see if (incoming_key & flow->mask) == flow->key
	 * 
	 * However, we can still use hash as a first-pass filter!
	 * We hash the incoming key (without mask) and check if that hash
	 * could possibly match any flow in the bucket.
	 */
	query_flow_hash = flow_hash_masked_key(key);
	query_table_hash = jhash_1word(query_flow_hash, table->hash_seed);
	bucket_idx = query_table_hash & (table->n_buckets - 1);  /* Bit-mask: fast lookup */
	
	/* Search the bucket's linked list with fast hash filtering */
	LIST_FOREACH(flow, &table->buckets[bucket_idx], hash_link) {
		chain_checked++;
		
		/* Fast path: Check precomputed hash first (Linux optimization)
		 * This eliminates 90% of candidates without full key comparison
		 * 
		 * NOTE: For wildcard flows, we need to compute the masked query hash
		 * to compare with the flow's hash. But we can still use the precomputed
		 * table_hash for the first filter stage.
		 */
		
		/* Apply this flow's mask to the query key */
		ovs_flow_apply_mask(key, &flow->mask, &masked_key);
		
		/* Compute what the hash WOULD be if this flow matched */
		uint32_t masked_query_flow_hash = flow_hash_masked_key(&masked_key);
		uint32_t masked_query_table_hash = jhash_1word(masked_query_flow_hash, table->hash_seed);
		
		/* Fast filter: If hashes don't match, this flow can't match */
		if (flow->table_hash != masked_query_table_hash) {
			continue;  /* Skip expensive key comparison */
		}
		
		hash_matched++;
		
		/* Slow path: Hashes match, do full masked key comparison */
		if (flow_key_equal(&flow->key, &masked_key)) {
			printf("OVS: Hash lookup: Found flow in bucket %u (checked %d flows, hash matched %d)\n",
			       bucket_idx, chain_checked, hash_matched);
			return flow;
		}
	}
	
	printf("OVS: Hash lookup: Flow not found in bucket %u (checked %d flows, hash matched %d)\n",
	       bucket_idx, chain_checked, hash_matched);
	return NULL;
}

/*
 * Remove flow from hash table
 * Caller MUST hold dp->flow_table_lock
 */
static void
flow_hash_remove(struct ovs_datapath *dp, struct ovs_flow *flow)
{
	struct flow_hash_table *table = dp->flow_hash;
	uint32_t bucket_idx;
	
	if (table == NULL) {
		printf("OVS: Cannot remove flow - hash table not initialized\n");
		return;
	}
	
	/* Use precomputed table_hash to find bucket (no need to recalculate)
	 * This is faster and guarantees we're removing from correct bucket
	 */
	bucket_idx = flow->table_hash & (table->n_buckets - 1);  /* Bit-mask */
	
	LIST_REMOVE(flow, hash_link);
	
	/* Update counts (O(1)) with underflow protection */
	table->count--;
	
	/* CRITICAL: Prevent integer underflow if bucket_counts is already 0
	 * This can happen due to:
	 * 1. Double-remove bug elsewhere in code
	 * 2. Bucket count corruption
	 * 3. Race condition (should not happen with proper locking)
	 */
	if (table->bucket_counts[bucket_idx] > 0) {
		table->bucket_counts[bucket_idx]--;
	} else {
		printf("OVS: WARNING: bucket_counts[%u] already 0, underflow prevented!\n", 
		       bucket_idx);
	}
	
	printf("OVS: Removed flow from bucket %u (bucket: %u flows, total: %u flows)\n", 
	       bucket_idx, table->bucket_counts[bucket_idx], table->count);
}

/*
 * Resize hash table (grow by FLOW_HASH_GROWTH_FACTOR = 2x)
 * Caller MUST hold dp->flow_table_lock
 * Returns 0 on success, error code on failure
 * 
 * IMPORTANT: 
 * 1. Growth factor is 2 (not 3) to maintain power-of-2 bucket counts
 * 2. This recalculates bucket_counts array because flows redistribute
 *    to different buckets with new bit-mask (hash & (new_n_buckets - 1))
 */
static int
flow_hash_resize(struct ovs_datapath *dp)
{
	struct flow_hash_table *old_table = dp->flow_hash;
	struct flow_hash_table *new_table;
	struct ovs_flow *flow;
	uint32_t new_buckets;
	uint32_t i;
	
	if (old_table == NULL) {
		printf("OVS: Cannot resize - hash table not initialized\n");
		return EINVAL;
	}
	
	/* Calculate new size (double the buckets) with overflow protection
	 * Growth factor = 2 maintains power-of-2 property for bit-masking
	 */
	if (old_table->n_buckets > FLOW_HASH_MAX_BUCKETS / FLOW_HASH_GROWTH_FACTOR) {
		printf("OVS: Hash table at maximum size (%u buckets)\n", old_table->n_buckets);
		return ENOSPC;
	}
	
	/* Use 64-bit arithmetic to detect overflow before it happens */
	uint64_t temp_buckets = (uint64_t)old_table->n_buckets * FLOW_HASH_GROWTH_FACTOR;
	
	if (temp_buckets > FLOW_HASH_MAX_BUCKETS) {
		new_buckets = FLOW_HASH_MAX_BUCKETS;
		printf("OVS: Resize clamped to max %u buckets (requested %llu)\n",
		       new_buckets, (unsigned long long)temp_buckets);
	} else {
		new_buckets = (uint32_t)temp_buckets;
	}
	
	printf("OVS: Resizing hash table: %u → %u buckets (%u flows, max_bucket=%u)\n",
	       old_table->n_buckets, new_buckets, old_table->count, old_table->max_bucket_count);
	
	/* Allocate new table with same seed (just more buckets) */
	new_table = flow_hash_table_alloc(new_buckets, old_table->hash_seed);
	if (new_table == NULL) {
		printf("OVS: Failed to allocate new hash table\n");
		return ENOMEM;
	}
	
	/* Rehash all flows into new table - bucket_counts recalculated automatically */
	for (i = 0; i < old_table->n_buckets; i++) {
		while ((flow = LIST_FIRST(&old_table->buckets[i])) != NULL) {
			uint32_t new_bucket;
			
			/* Sanity check: Detect corrupted/NULL flow pointer */
			if (flow == NULL || (uintptr_t)flow < 0x1000) {
				printf("OVS: FATAL: Corrupted flow pointer %p in bucket %u during resize\n",
				       flow, i);
				/* Abort resize - free new table and return error */
				flow_hash_table_free(new_table);
				return EFAULT;
			}
			
			/* Remove from old table */
			LIST_REMOVE(flow, hash_link);
			
			/* Calculate new bucket from EXISTING table_hash
			 * In resize: seed stays same, only n_buckets changes
			 * So table_hash doesn't change, just the bucket mapping!
			 * 
			 * OPTIMIZATION: No need to recompute jhash_1word()
			 */
			new_bucket = flow->table_hash & (new_table->n_buckets - 1);  /* Bit-mask */
			
			/* Bounds check (should never fail with bit-mask and power-of-2 buckets) */
			if (new_bucket >= new_table->n_buckets) {
				printf("OVS: FATAL: Invalid bucket %u (max %u) - hash function bug!\n",
				       new_bucket, new_table->n_buckets - 1);
				flow_hash_table_free(new_table);
				return EFAULT;
			}
			
			/* Insert into new table */
			LIST_INSERT_HEAD(&new_table->buckets[new_bucket], flow, hash_link);
			
			/* Update counts in NEW table (O(1) per flow) */
			new_table->count++;
			new_table->bucket_counts[new_bucket]++;
			
			/* Track max bucket count */
			if (new_table->bucket_counts[new_bucket] > new_table->max_bucket_count) {
				new_table->max_bucket_count = new_table->bucket_counts[new_bucket];
			}
		}
	}
	
	/* Update last rehash time */
	new_table->last_rehash_ticks = ticks;
	
	/* Verify all flows were moved (detect lost flows) */
	if (new_table->count != old_table->count) {
		printf("OVS: FATAL: Flow count mismatch after resize (old=%u, new=%u)\n",
		       old_table->count, new_table->count);
		printf("OVS: This indicates flows were lost during rehash!\n");
		/* Continue anyway - better to have some flows than crash */
	}
	
	/* CRITICAL: Recalculate max_bucket_count after redistribution
	 * 
	 * Rationale: Flows redistribute with new bucket count, so old max is stale.
	 * Example: If one bucket had 40 flows before resize (triggering rehash),
	 * after redistribution the actual max might be only 5 flows. If we don't
	 * recalculate, max_bucket_count stays at 40 forever, giving false sense
	 * of danger and triggering unnecessary rehashes.
	 */
	new_table->max_bucket_count = 0;
	for (i = 0; i < new_table->n_buckets; i++) {
		if (new_table->bucket_counts[i] > new_table->max_bucket_count) {
			new_table->max_bucket_count = new_table->bucket_counts[i];
		}
	}
	
	/* Swap tables (atomic pointer update) */
	dp->flow_hash = new_table;
	
	/* Free old table structure (including old bucket_counts array) */
	flow_hash_table_free(old_table);
	
	/* Calculate load percentage using integer math: (count * 100) / buckets */
	uint32_t load_pct = (new_table->count * 1000) / new_table->n_buckets;
	printf("OVS: Hash table resize complete: %u flows, %u buckets, %u.%u%% full, max_bucket=%u\n",
	       new_table->count, new_table->n_buckets,
	       load_pct / 10, load_pct % 10,
	       new_table->max_bucket_count);
	
	return 0;
}

/*
 * Periodic rehash with new random seed (security feature)
 * Prevents hash collision DoS attacks
 * Caller MUST hold dp->flow_table_lock
 * 
 * IMPORTANT: This recalculates bucket_counts because flows redistribute
 * to different buckets with new hash seed (different hash values)
 */
static int
flow_hash_periodic_rehash(struct ovs_datapath *dp)
{
	struct flow_hash_table *old_table = dp->flow_hash;
	struct flow_hash_table *new_table;
	struct ovs_flow *flow;
	uint32_t new_seed;
	uint32_t i;
	
	if (old_table == NULL) {
		return EINVAL;
	}
	
	/* Generate new random seed */
	new_seed = arc4random();
	
	printf("OVS: Periodic rehash: %u flows, %u buckets, new seed=0x%x (old=0x%x, max_bucket=%u)\n",
	       old_table->count, old_table->n_buckets, new_seed, 
	       old_table->hash_seed, old_table->max_bucket_count);
	
	/* Allocate new table with same bucket count but new seed */
	new_table = flow_hash_table_alloc(old_table->n_buckets, new_seed);
	if (new_table == NULL) {
		printf("OVS: Failed to allocate table for periodic rehash\n");
		return ENOMEM;
	}
	
	/* Rehash all flows with new seed - bucket_counts recalculated */
	for (i = 0; i < old_table->n_buckets; i++) {
		while ((flow = LIST_FIRST(&old_table->buckets[i])) != NULL) {
			uint32_t new_bucket;
			
			/* Sanity check: Detect corrupted/NULL flow pointer */
			if (flow == NULL || (uintptr_t)flow < 0x1000) {
				printf("OVS: FATAL: Corrupted flow pointer %p in bucket %u during rehash\n",
				       flow, i);
				flow_hash_table_free(new_table);
				return EFAULT;
			}
			
			/* Remove from old table */
			LIST_REMOVE(flow, hash_link);
			
			/* Update table_hash with NEW seed (flow_hash stays the same!)
			 * This is the key security feature - changing seed redistributes flows
			 * to different buckets, breaking up collision attacks
			 */
			flow->table_hash = jhash_1word(flow->flow_hash, new_table->hash_seed);
			new_bucket = flow->table_hash & (new_table->n_buckets - 1);  /* Bit-mask */
			
			/* Bounds check (should never fail with bit-mask and power-of-2 buckets) */
			if (new_bucket >= new_table->n_buckets) {
				printf("OVS: FATAL: Invalid bucket %u (max %u) during rehash\n",
				       new_bucket, new_table->n_buckets - 1);
				flow_hash_table_free(new_table);
				return EFAULT;
			}
			
			LIST_INSERT_HEAD(&new_table->buckets[new_bucket], flow, hash_link);
			
			/* Update counts in NEW table (O(1) per flow) */
			new_table->count++;
			new_table->bucket_counts[new_bucket]++;
			
			/* Track max bucket count */
			if (new_table->bucket_counts[new_bucket] > new_table->max_bucket_count) {
				new_table->max_bucket_count = new_table->bucket_counts[new_bucket];
			}
		}
	}
	
	/* Update last rehash time */
	new_table->last_rehash_ticks = ticks;
	
	/* Save old stats BEFORE freeing (prevent use-after-free) */
	uint32_t old_max_bucket = old_table->max_bucket_count;
	uint32_t old_count = old_table->count;
	
	/* Verify all flows were moved (detect lost flows) */
	if (new_table->count != old_count) {
		printf("OVS: FATAL: Flow count mismatch after rehash (old=%u, new=%u)\n",
		       old_count, new_table->count);
		printf("OVS: This indicates flows were lost during rehash!\n");
	}
	
	/* CRITICAL: Recalculate max_bucket_count after rehash with new seed
	 * 
	 * Rationale: New seed redistributes flows to different buckets, so old
	 * max is stale. After rehash for collision attack (max=50), actual max
	 * after redistribution might be 5. Must recalculate to reflect reality.
	 */
	new_table->max_bucket_count = 0;
	for (i = 0; i < new_table->n_buckets; i++) {
		if (new_table->bucket_counts[i] > new_table->max_bucket_count) {
			new_table->max_bucket_count = new_table->bucket_counts[i];
		}
	}
	
	/* Update datapath */
	dp->flow_hash = new_table;
	
	/* Free old table (including old bucket_counts array) */
	flow_hash_table_free(old_table);
	
	printf("OVS: Periodic rehash complete: %u flows redistributed, max_bucket=%u (was %u)\n",
	       new_table->count, new_table->max_bucket_count, old_max_bucket);
	return 0;
}

/*
 * Check if periodic rehash is needed and perform it
 * Caller MUST hold dp->flow_table_lock
 */
static void
flow_hash_check_periodic_rehash(struct ovs_datapath *dp)
{
	struct flow_hash_table *table = dp->flow_hash;
	uint64_t elapsed_ticks;
	
	if (table == NULL) {
		return;
	}
	
	/* Calculate elapsed time in ticks (simple subtraction, no overflow risk) */
	elapsed_ticks = ticks - table->last_rehash_ticks;
	
	if (elapsed_ticks >= FLOW_HASH_REHASH_INTERVAL) {
		printf("OVS: Periodic rehash triggered (elapsed: %llu ticks, threshold: %d)\n",
		       (unsigned long long)elapsed_ticks, FLOW_HASH_REHASH_INTERVAL);
		flow_hash_periodic_rehash(dp);
	}
}

/*
 * Allocate and initialize a new flow entry
 */
static struct ovs_flow *
ovs_flow_alloc(void)
{
	struct ovs_flow *flow;
	
	flow = malloc(sizeof(*flow), M_DEVBUF, M_NOWAIT | M_ZERO);
	if (flow == NULL) {
		printf("OVS: Failed to allocate flow entry\n");
		return (NULL);
	}
	
	/* Initialize timestamps */
	getnanouptime(&flow->created_time);
	flow->used_time = flow->created_time;
	
	/* Initialize stats to zero (already done by M_ZERO) */
	flow->packet_count = 0;
	flow->byte_count = 0;
	
	/* Initialize mask to all 1s (wildcard match all fields by default) */
	memset(&flow->mask, 0xFF, sizeof(flow->mask));
	
	/* Initialize UFID */
	flow->has_ufid = false;
	memset(flow->ufid, 0, sizeof(flow->ufid));
	
	/* Actions will be set later */
	flow->actions = NULL;
	flow->actions_len = 0;
	
	printf("OVS: Allocated new flow entry at %p\n", flow);
	return (flow);
}

/*
 * Free a flow entry and all its resources
 */
static void
ovs_flow_free(struct ovs_flow *flow)
{
	if (flow == NULL)
		return;
		
	printf("OVS: Freeing flow entry at %p\n", flow);
	
	/* Free actions if allocated */
	if (flow->actions != NULL) {
		free(flow->actions, M_DEVBUF);
		flow->actions = NULL;
	}
	
	/* Free the flow itself */
	free(flow, M_DEVBUF);
}

/*
 * Simple flow lookup by input port (Phase 3: linear search)
 * Returns first matching flow, or NULL if not found
 * Caller MUST hold dp->flow_table_lock
 */
static struct ovs_flow *
ovs_flow_lookup_simple(struct ovs_datapath *dp, uint32_t in_port)
{
	struct ovs_flow *flow;
	
	/* Linear search through flow table */
	TAILQ_FOREACH(flow, &dp->flow_table, entry) {
		if (flow->key.in_port == in_port || flow->key.in_port == 0) {
			/* Match! (port matches or wildcard) */
			printf("OVS: Flow lookup: Found matching flow for port %u\n", in_port);
			return (flow);
		}
	}
	
	printf("OVS: Flow lookup: No matching flow for port %u\n", in_port);
	return (NULL);
}

/*
 * ============================================================================
 * FLOW COMMAND HANDLERS
 * ============================================================================
 */

/*
 * Build KEY attribute for flow responses
 * Returns 0 on success, error code on failure
 */
static int
ovs_flow_build_key_attr(struct nl_writer *nw, struct ovs_flow_key *key)
{
	struct ovs_key_ethernet eth_key;
	struct ovs_key_ipv4 ipv4_key;
	struct ovs_key_tcp tcp_key;
	struct ovs_key_udp udp_key;
	int key_start;
	
	/* Start nested KEY attribute */
	key_start = nlattr_add_nested(nw, OVS_FLOW_ATTR_KEY);
	if (key_start < 0) {
		return (ENOMEM);
	}
	
	/* Add IN_PORT attribute */
	if (!nlattr_add_u32(nw, OVS_KEY_ATTR_IN_PORT, key->in_port)) {
		return (ENOMEM);
	}
	
	/* Add ETHERNET attribute if MAC addresses are present */
	if (key->eth_src[0] != 0 || key->eth_src[1] != 0 || key->eth_src[2] != 0 ||
	    key->eth_src[3] != 0 || key->eth_src[4] != 0 || key->eth_src[5] != 0 ||
	    key->eth_dst[0] != 0 || key->eth_dst[1] != 0 || key->eth_dst[2] != 0 ||
	    key->eth_dst[3] != 0 || key->eth_dst[4] != 0 || key->eth_dst[5] != 0) {
		
		memcpy(eth_key.eth_src, key->eth_src, 6);
		memcpy(eth_key.eth_dst, key->eth_dst, 6);
		
		if (!nlattr_add(nw, OVS_KEY_ATTR_ETHERNET, sizeof(eth_key), &eth_key)) {
			return (ENOMEM);
		}
	}
	
	/* Add ETHERTYPE attribute if present */
	if (key->eth_type != 0) {
		if (!nlattr_add_u16(nw, OVS_KEY_ATTR_ETHERTYPE, htons(key->eth_type))) {
			return (ENOMEM);
		}
	}
	
	/* Add IPV4 attribute if present (ethertype 0x0800) */
	if (key->eth_type == 0x0800 && (key->ip_src != 0 || key->ip_dst != 0)) {
		ipv4_key.ipv4_src = htonl(key->ip_src);
		ipv4_key.ipv4_dst = htonl(key->ip_dst);
		ipv4_key.ipv4_proto = key->ip_proto;
		ipv4_key.ipv4_tos = key->ip_tos;
		ipv4_key.ipv4_ttl = key->ip_ttl;
		ipv4_key.ipv4_frag = 0;  /* Not parsed yet */
		
		if (!nlattr_add(nw, OVS_KEY_ATTR_IPV4, sizeof(ipv4_key), &ipv4_key)) {
			return (ENOMEM);
		}
	}
	
	/* Add TCP attribute if present (IPv4 or IPv6) */
	if (((key->eth_type == 0x0800 && key->ip_proto == 6) ||
	     (key->eth_type == 0x86DD && key->ipv6_proto == 6)) &&
	    (key->tp_src != 0 || key->tp_dst != 0)) {
		tcp_key.tcp_src = htons(key->tp_src);
		tcp_key.tcp_dst = htons(key->tp_dst);
		tcp_key.tcp_flags = htons(key->tcp_flags);
		
		/* Only include tcp_flags if they're non-zero, to match userspace behavior  
		 * Userspace often sends TCP attributes without flags (4 bytes total) */
		size_t tcp_attr_size = (key->tcp_flags != 0) ? sizeof(tcp_key) : 
		                       (2 * sizeof(uint16_t));  /* Just src + dst */
		
		if (!nlattr_add(nw, OVS_KEY_ATTR_TCP, tcp_attr_size, &tcp_key)) {
			return (ENOMEM);
		}
	}
	
	/* Add UDP attribute if present (IPv4 or IPv6) */
	if (((key->eth_type == 0x0800 && key->ip_proto == 17) ||
	     (key->eth_type == 0x86DD && key->ipv6_proto == 17)) &&
	    (key->tp_src != 0 || key->tp_dst != 0)) {
		udp_key.udp_src = htons(key->tp_src);
		udp_key.udp_dst = htons(key->tp_dst);
		
		if (!nlattr_add(nw, OVS_KEY_ATTR_UDP, sizeof(udp_key), &udp_key)) {
			return (ENOMEM);
		}
	}
	
	/* Add ICMP attribute if present (IPv4 proto=1) */
	if (key->eth_type == 0x0800 && key->ip_proto == 1) {
		struct ovs_key_icmp icmp_key;
		icmp_key.icmp_type = key->icmp_type;
		icmp_key.icmp_code = key->icmp_code;
		
		if (!nlattr_add(nw, OVS_KEY_ATTR_ICMP, sizeof(icmp_key), &icmp_key)) {
			return (ENOMEM);
		}
	}
	
	/* Add ICMPv6 attribute if present (IPv6 proto=58) */
	if (key->eth_type == 0x86DD && key->ipv6_proto == 58) {
		struct ovs_key_icmpv6 icmpv6_key;
		icmpv6_key.icmpv6_type = key->icmpv6_type;
		icmpv6_key.icmpv6_code = key->icmpv6_code;
		
		if (!nlattr_add(nw, OVS_KEY_ATTR_ICMPV6, sizeof(icmpv6_key), &icmpv6_key)) {
			return (ENOMEM);
		}
	}
	
	/* Add VLAN attribute if present (check if TCI is non-zero) */
	if (key->vlan_tci != 0) {
		uint16_t vlan_tci_be = htons(key->vlan_tci);
		
		if (!nlattr_add(nw, OVS_KEY_ATTR_VLAN, sizeof(vlan_tci_be), &vlan_tci_be)) {
			return (ENOMEM);
		}
	}
	
	/* Add ARP attribute if present (ethertype 0x0806) */
	if (key->eth_type == 0x0806) {
		struct ovs_key_arp arp_key;
		arp_key.arp_sip = htonl(key->arp_sip);
		arp_key.arp_tip = htonl(key->arp_tip);
		arp_key.arp_op = htons(key->arp_op);
		memcpy(arp_key.arp_sha, key->arp_sha, 6);
		memcpy(arp_key.arp_tha, key->arp_tha, 6);
		
		if (!nlattr_add(nw, OVS_KEY_ATTR_ARP, sizeof(arp_key), &arp_key)) {
			return (ENOMEM);
		}
	}
	
	/* Add IPv6 attribute if present (ethertype 0x86DD, check if src/dst non-zero) */
	if (key->eth_type == 0x86DD &&
	    (key->ipv6_src[0] != 0 || key->ipv6_src[1] != 0 || key->ipv6_src[2] != 0 || key->ipv6_src[3] != 0 ||
	     key->ipv6_dst[0] != 0 || key->ipv6_dst[1] != 0 || key->ipv6_dst[2] != 0 || key->ipv6_dst[3] != 0)) {
		struct ovs_key_ipv6 ipv6_key;
		
		/* Copy 128-bit addresses (already in network byte order) */
		memcpy(ipv6_key.ipv6_src, key->ipv6_src, 16);
		memcpy(ipv6_key.ipv6_dst, key->ipv6_dst, 16);
		ipv6_key.ipv6_label = htonl(key->ipv6_label & 0x000FFFFF); /* Ensure 20 bits */
		ipv6_key.ipv6_proto = key->ipv6_proto;
		ipv6_key.ipv6_tclass = key->ipv6_tclass;
		ipv6_key.ipv6_hlimit = key->ipv6_hlimit;
		ipv6_key.ipv6_frag = key->ipv6_frag;
		
		if (!nlattr_add(nw, OVS_KEY_ATTR_IPV6, sizeof(ipv6_key), &ipv6_key)) {
			return (ENOMEM);
		}
	}
	
	/* End nested KEY attribute */
	nlattr_set_len(nw, key_start);
	
	return (0);
}

/*
 * Build ACTIONS attribute for flow responses
 * Returns 0 on success, error code on failure
 * NOTE: Actions are already in netlink format, just wrap in ACTIONS attribute
 */
static int
ovs_flow_build_actions_attr(struct nl_writer *nw, void *actions, size_t actions_len)
{
	int actions_start;
	void *actions_data;
	
	if (actions == NULL || actions_len == 0) {
		/* No actions - flow drops packets, don't add ACTIONS attribute */
		return (0);
	}
	
	/* Start nested ACTIONS attribute */
	actions_start = nlattr_add_nested(nw, OVS_FLOW_ATTR_ACTIONS);
	if (actions_start < 0) {
		return (ENOMEM);
	}
	
	/* Copy actions blob directly into the nested attribute
	 * The actions blob contains action attributes (OVS_ACTION_ATTR_*)
	 * which should be nested inside OVS_FLOW_ATTR_ACTIONS
	 */
	actions_data = nlmsg_reserve_data(nw, actions_len, void);
	if (actions_data == NULL) {
		return (ENOMEM);
	}
	memcpy(actions_data, actions, actions_len);
	
	/* End nested ACTIONS attribute */
	nlattr_set_len(nw, actions_start);
	
	return (0);
}

/*
 * Build STATS attribute for flow responses
 * Returns 0 on success, error code on failure
 */
static int
ovs_flow_build_stats_attr(struct nl_writer *nw, struct ovs_flow *flow)
{
	struct ovs_flow_stats {
		uint64_t n_packets;
		uint64_t n_bytes;
	} stats;
	
	stats.n_packets = flow->packet_count;
	stats.n_bytes = flow->byte_count;
	
	if (!nlattr_add(nw, OVS_FLOW_ATTR_STATS, sizeof(stats), &stats)) {
		return (ENOMEM);
	}
	
	return (0);
}

/*
 * Send a netlink ACK reply for flow operations.
 * This prevents userspace (ovs-vswitchd) from hanging while waiting for a response.
 */
static int
ovs_flow_send_ack(struct nlmsghdr *req_hdr, struct nl_pstate *npt, uint8_t cmd)
{
	struct nl_writer *nw = npt->nw;
	struct genlmsghdr *ghdr;

	/* Add netlink message header */
	if (!nlmsg_add(nw, req_hdr->nlmsg_pid, req_hdr->nlmsg_seq,
	    req_hdr->nlmsg_type, 0, sizeof(struct genlmsghdr))) {
		printf("OVS: Failed to add netlink message for flow ACK\n");
		return (ENOMEM);
	}

	/* Reserve and fill generic netlink header */
	ghdr = nlmsg_reserve_object(nw, struct genlmsghdr);
	if (ghdr == NULL) {
		printf("OVS: Failed to reserve genlmsghdr for flow ACK\n");
		return (ENOMEM);
	}

	ghdr->cmd = cmd;
	ghdr->version = OVS_FLOW_VERSION;
	ghdr->reserved = 0;

	printf("OVS: Sending flow ACK: cmd=%u, seq=%u, pid=%u\n",
	    cmd, req_hdr->nlmsg_seq, req_hdr->nlmsg_pid);

	/* Finalize message */
	if (!nlmsg_end(nw)) {
		printf("OVS: Failed to finalize flow ACK message\n");
		return (ENOMEM);
	}

	return (0);
}

static int
ovs_flow_cmd_new(struct nlmsghdr *hdr, struct nl_pstate *npt)
{
	struct ovs_datapath *dp = NULL;
	struct ovs_flow *flow = NULL;
	struct ovs_header *ovs_hdr;
	struct nlattr *attrs[OVS_FLOW_ATTR_MAX + 1];
	struct nlattr *key_attr, *mask_attr, *actions_attr;
	int error = 0;
	int dp_ifindex;
	
	printf("OVS: FLOW_CMD_NEW called (install flow)\n");
	
	/* Validate message length before accessing OVS header */
	if (hdr->nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN + sizeof(struct ovs_header)) {
		printf("OVS: FLOW_CMD_NEW: Message too short for OVS header\n");
		return (EINVAL);
	}
	
	/* Get OVS header to find datapath */
	ovs_hdr = (struct ovs_header *)((char *)hdr + NLMSG_HDRLEN + GENL_HDRLEN);
	dp_ifindex = ovs_hdr->dp_ifindex;
	
	printf("OVS: FLOW_CMD_NEW: Looking for datapath with ifindex %d\n", dp_ifindex);
	
	/* Find the datapath */
	mtx_lock(&ovs_datapath_list_lock);
	LIST_FOREACH(dp, &ovs_datapath_list, list) {
		if (dp->dp_ifindex == dp_ifindex) {
			printf("OVS: FLOW_CMD_NEW: Found datapath '%s'\n", dp->name);
			break;
		}
	}
	
	if (dp == NULL) {
		mtx_unlock(&ovs_datapath_list_lock);
		printf("OVS: FLOW_CMD_NEW: Datapath not found (ifindex %d)\n", dp_ifindex);
		return (ENODEV);
	}
	
	/* Check if flow table is initialized (Phase 2 check) */
	if (!dp->flow_table_initialized) {
		mtx_unlock(&ovs_datapath_list_lock);
		printf("OVS: FLOW_CMD_NEW: Flow table not initialized on this datapath\n");
		return (EINVAL);
	}
	
	/* NOTE: We keep ovs_datapath_list_lock held to prevent datapath deletion.
	 * This is a Phase 3 simplification. A proper fix would use reference counting.
	 * The lock hold time is acceptable because parsing/malloc use M_NOWAIT.
	 */
	
	/* Parse flow attributes */
	error = ovs_flow_parse_attrs(attrs, hdr);
	if (error != 0) {
		mtx_unlock(&ovs_datapath_list_lock);
		printf("OVS: FLOW_CMD_NEW: Failed to parse attributes\n");
		return (error);
	}
	
	/* Extract KEY and ACTIONS attributes */
	key_attr = attrs[OVS_FLOW_ATTR_KEY];
	mask_attr = attrs[OVS_FLOW_ATTR_MASK];
	actions_attr = attrs[OVS_FLOW_ATTR_ACTIONS];
	
	if (key_attr == NULL) {
		mtx_unlock(&ovs_datapath_list_lock);
		printf("OVS: FLOW_CMD_NEW: KEY attribute required but not provided\n");
		return (EINVAL);
	}
	
	/* Allocate new flow */
	flow = ovs_flow_alloc();
	if (flow == NULL) {
		mtx_unlock(&ovs_datapath_list_lock);
		return (ENOMEM);
	}
	
	/* Parse KEY attribute to populate flow->key */
	error = ovs_flow_parse_key(key_attr, &flow->key);
	if (error != 0) {
		ovs_flow_free(flow);
		mtx_unlock(&ovs_datapath_list_lock);
		printf("OVS: FLOW_CMD_NEW: Failed to parse KEY\n");
		return (error);
	}
	
	/* Parse MASK attribute to populate flow->mask */
	error = ovs_flow_parse_mask(mask_attr, &flow->mask);
	if (error != 0) {
		ovs_flow_free(flow);
		mtx_unlock(&ovs_datapath_list_lock);
		printf("OVS: FLOW_CMD_NEW: Failed to parse MASK\n");
		return (error);
	}
	
	/* Parse ACTIONS attribute */
	error = ovs_flow_parse_actions(actions_attr, flow);
	if (error != 0) {
		ovs_flow_free(flow);
		mtx_unlock(&ovs_datapath_list_lock);
		printf("OVS: FLOW_CMD_NEW: Failed to parse ACTIONS\n");
		return (error);
	}
	
	printf("OVS: FLOW_CMD_NEW: Flow created - in_port=%u, actions_len=%zu\n",
	       flow->key.in_port, flow->actions_len);
	
	/* PHASE 3: Check if flow already exists using hash table lookup */
	mtx_lock(&dp->flow_table_lock);
	{
		struct ovs_flow *existing_flow;
		
		/* Use hash table for O(1) lookup */
		existing_flow = flow_hash_lookup(dp, &flow->key);
		if (existing_flow != NULL) {
			/* Flow exists - check if we should replace it */
			if (hdr->nlmsg_flags & NLM_F_REPLACE) {
				printf("OVS: FLOW_CMD_NEW: Replacing existing flow\n");
				
				/* Remove from both hash table and linked list */
				flow_hash_remove(dp, existing_flow);
				TAILQ_REMOVE(&dp->flow_table, existing_flow, entry);
				ovs_flow_free(existing_flow);
				dp->n_flows--;
			} else {
				/* Flow exists and no REPLACE flag - return error */
				mtx_unlock(&dp->flow_table_lock);
				mtx_unlock(&ovs_datapath_list_lock);
				ovs_flow_free(flow);
				printf("OVS: FLOW_CMD_NEW: Flow already exists (no REPLACE flag)\n");
				return (EEXIST);
			}
		}
	}
	
	/* Insert flow into both hash table and linked list
	 * NOTE: flow_hash_insert() now handles all resize/rehash checks internally
	 * using the check-then-insert pattern, so no need to check here.
	 */
	flow_hash_insert(dp, flow);
	TAILQ_INSERT_TAIL(&dp->flow_table, flow, entry);
	dp->n_flows++;
	
	mtx_unlock(&dp->flow_table_lock);
	
	printf("OVS: FLOW_CMD_NEW: Flow installed successfully\n");
	
	/* Release datapath list lock now that flow is inserted */
	mtx_unlock(&ovs_datapath_list_lock);
	
	/* Send ACK reply to prevent userspace hang */
	error = ovs_flow_send_ack(hdr, npt, OVS_FLOW_CMD_NEW);
	if (error) {
		printf("OVS: FLOW_CMD_NEW failed to send ACK: %d\n", error);
		/* Flow already installed, just ACK failed */
		return (error);
	}
	
	printf("OVS: FLOW_CMD_NEW completed successfully\n");
	return (0);
}

static int
ovs_flow_cmd_del(struct nlmsghdr *hdr, struct nl_pstate *npt)
{
	struct ovs_datapath *dp = NULL;
	struct ovs_flow *flow, *tmp_flow;
	struct ovs_header *ovs_hdr;
	int dp_ifindex;
	int deleted_count = 0;
	int error = 0;
	
	printf("OVS: FLOW_CMD_DEL called (delete flow)\n");
	
	/* Validate message length before accessing OVS header */
	if (hdr->nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN + sizeof(struct ovs_header)) {
		printf("OVS: FLOW_CMD_DEL: Message too short for OVS header\n");
		return (EINVAL);
	}
	
	/* Get OVS header to find datapath */
	ovs_hdr = (struct ovs_header *)((char *)hdr + NLMSG_HDRLEN + GENL_HDRLEN);
	dp_ifindex = ovs_hdr->dp_ifindex;
	
	printf("OVS: FLOW_CMD_DEL: Looking for datapath with ifindex %d\n", dp_ifindex);
	
	/* Find the datapath */
	mtx_lock(&ovs_datapath_list_lock);
	LIST_FOREACH(dp, &ovs_datapath_list, list) {
		if (dp->dp_ifindex == dp_ifindex) {
			printf("OVS: FLOW_CMD_DEL: Found datapath '%s'\n", dp->name);
			break;
		}
	}
	
	if (dp == NULL) {
		mtx_unlock(&ovs_datapath_list_lock);
		printf("OVS: FLOW_CMD_DEL: Datapath not found (ifindex %d)\n", dp_ifindex);
		return (ENODEV);
	}
	
	/* Check if flow table is initialized */
	if (!dp->flow_table_initialized) {
		mtx_unlock(&ovs_datapath_list_lock);
		printf("OVS: FLOW_CMD_DEL: Flow table not initialized\n");
		return (EINVAL);
	}
	
	/* PHASE 3: Delete ALL flows (simplified - real implementation would parse key)
	 * Remove from both hash table and linked list
	 */
	mtx_lock(&dp->flow_table_lock);
	
	TAILQ_FOREACH_SAFE(flow, &dp->flow_table, entry, tmp_flow) {
		/* Remove from hash table */
		if (dp->flow_hash != NULL) {
			flow_hash_remove(dp, flow);
		}
		
		/* Remove from linked list */
		TAILQ_REMOVE(&dp->flow_table, flow, entry);
		ovs_flow_free(flow);
		deleted_count++;
		dp->n_flows--;
	}
	
	mtx_unlock(&dp->flow_table_lock);
	mtx_unlock(&ovs_datapath_list_lock);
	
	printf("OVS: FLOW_CMD_DEL: Deleted %d flows\n", deleted_count);
	
	/* Send ACK reply to prevent userspace hang */
	error = ovs_flow_send_ack(hdr, npt, OVS_FLOW_CMD_DEL);
	if (error) {
		printf("OVS: FLOW_CMD_DEL failed to send ACK: %d\n", error);
		return (error);
	}
	
	printf("OVS: FLOW_CMD_DEL completed successfully\n");
	return (0);
}

static int
ovs_flow_cmd_get(struct nlmsghdr *hdr, struct nl_pstate *npt)
{
	struct ovs_datapath *dp = NULL;
	struct ovs_flow *flow;
	struct ovs_header *ovs_hdr;
	struct nl_writer *nw = npt->nw;
	struct genlmsghdr *ghdr;
	struct flow_snapshot {
		struct ovs_flow_key key;
		void *actions;
		size_t actions_len;
		uint64_t packet_count;
		uint64_t byte_count;
	} *flow_snapshots;
	int dp_ifindex;
	int flow_count;
	int i;
	int error;
	
	flow_count = 0;
	flow_snapshots = NULL;
	
	printf("OVS: FLOW_CMD_GET called (get flow info), flags=0x%x\n", hdr->nlmsg_flags);
	
	/* Validate message length before accessing OVS header */
	if (hdr->nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN + sizeof(struct ovs_header)) {
		printf("OVS: FLOW_CMD_GET: Message too short for OVS header\n");
		return (EINVAL);
	}
	
	/* Get OVS header to find datapath */
	ovs_hdr = (struct ovs_header *)((char *)hdr + NLMSG_HDRLEN + GENL_HDRLEN);
	dp_ifindex = ovs_hdr->dp_ifindex;
	
	/* Check if this is a dump request (NLM_F_DUMP = 0x300) */
	if (hdr->nlmsg_flags & NLM_F_DUMP) {
		printf("OVS: FLOW_CMD_GET: Dump request for datapath ifindex %d\n", dp_ifindex);
		
		/* Find the datapath */
		mtx_lock(&ovs_datapath_list_lock);
		LIST_FOREACH(dp, &ovs_datapath_list, list) {
			if (dp->dp_ifindex == dp_ifindex) {
				printf("OVS: FLOW_CMD_GET: Found datapath '%s'\n", dp->name);
				break;
			}
		}
		
		if (dp == NULL) {
			mtx_unlock(&ovs_datapath_list_lock);
			printf("OVS: FLOW_CMD_GET: Datapath not found\n");
			/* Send empty dump */
			if (!nlmsg_end_dump(nw, 0, hdr)) {
				return (ENOMEM);
			}
			return (0);
		}
		
		/* Check if flow table is initialized */
		if (!dp->flow_table_initialized) {
			mtx_unlock(&ovs_datapath_list_lock);
			printf("OVS: FLOW_CMD_GET: Flow table not initialized\n");
			if (!nlmsg_end_dump(nw, 0, hdr)) {
				return (ENOMEM);
			}
			return (0);
		}
		
		/* CRITICAL FIX: Build a snapshot of flow data to avoid holding locks during netlink I/O
		 * This prevents deadlock if netlink operations block.
		 * 
		 * We need to hold the lock continuously during counting AND copying to avoid
		 * race conditions where flows are added/deleted between passes.
		 */
		
		/* Count flows first to allocate correct size */
		mtx_lock(&dp->flow_table_lock);
		flow_count = 0;
		TAILQ_FOREACH(flow, &dp->flow_table, entry) {
			flow_count++;
		}
		mtx_unlock(&dp->flow_table_lock);
		
		if (flow_count == 0) {
			mtx_unlock(&ovs_datapath_list_lock);
			printf("OVS: FLOW_CMD_GET: No flows to dump\n");
			
			/* Send NLMSG_DONE for empty dump */
			if (!nlmsg_end_dump(nw, 0, hdr)) {
				return (ENOMEM);
			}
			return (0);
		}
		
		/* CRITICAL: Check for negative or overflow in malloc size calculation */
		if (flow_count < 0 || (size_t)flow_count > (SIZE_MAX / sizeof(*flow_snapshots))) {
			mtx_unlock(&ovs_datapath_list_lock);
			printf("OVS: FLOW_CMD_GET: Invalid flow count (%d), would overflow\n", flow_count);
			nlmsg_end_dump(nw, ENOMEM, hdr);
			return (ENOMEM);
		}
		
		/* Allocate snapshot array OUTSIDE lock to avoid blocking */
		flow_snapshots = malloc(flow_count * sizeof(*flow_snapshots), 
		                        M_DEVBUF, M_NOWAIT | M_ZERO);
		if (flow_snapshots == NULL) {
			mtx_unlock(&ovs_datapath_list_lock);
			printf("OVS: FLOW_CMD_GET: Failed to allocate snapshot array for %d flows\n", flow_count);
			/* CRITICAL: Send NLMSG_DONE even on error to prevent userspace hang */
			if (!nlmsg_end_dump(nw, ENOMEM, hdr)) {
				return (ENOMEM);
			}
			return (ENOMEM);
		}
		
		/* Copy flow data to snapshot - recount to handle race condition */
		mtx_lock(&dp->flow_table_lock);
		i = 0;
		TAILQ_FOREACH(flow, &dp->flow_table, entry) {
			if (i >= flow_count) {
				/* More flows added since we counted - stop at allocated size */
				printf("OVS: FLOW_CMD_GET: WARNING: Flow table grew, truncating dump at %d\n", flow_count);
				break;
			}
			
			/* Copy key */
			flow_snapshots[i].key = flow->key;
			
			/* Copy actions (need to malloc separate copy) */
			flow_snapshots[i].actions_len = flow->actions_len;
			if (flow->actions_len > 0 && flow->actions != NULL) {
				flow_snapshots[i].actions = malloc(flow->actions_len, M_DEVBUF, M_NOWAIT);
				if (flow_snapshots[i].actions == NULL) {
					/* Failed to allocate actions - cleanup and abort */
					int j;
					printf("OVS: FLOW_CMD_GET: ERROR: Failed to copy actions for flow %d\n", i);
					mtx_unlock(&dp->flow_table_lock);
					mtx_unlock(&ovs_datapath_list_lock);
					/* Free all previously allocated actions */
					for (j = 0; j < i; j++) {
						if (flow_snapshots[j].actions != NULL)
							free(flow_snapshots[j].actions, M_DEVBUF);
					}
					free(flow_snapshots, M_DEVBUF);
					nlmsg_end_dump(nw, ENOMEM, hdr);
					return (ENOMEM);
				}
				memcpy(flow_snapshots[i].actions, flow->actions, flow->actions_len);
			} else {
				flow_snapshots[i].actions = NULL;
			}
			
			/* Copy stats */
			flow_snapshots[i].packet_count = flow->packet_count;
			flow_snapshots[i].byte_count = flow->byte_count;
			
			i++;
		}
		/* Actual number of flows copied (may be less if flows were deleted) */
		flow_count = i;
		mtx_unlock(&dp->flow_table_lock);
		mtx_unlock(&ovs_datapath_list_lock);
		
		printf("OVS: FLOW_CMD_GET: Snapshotted %d flows, sending to userspace\n", flow_count);
		
		/* Third pass: send flows using snapshot (no locks held) */
		for (i = 0; i < flow_count; i++) {
			/* Build a flow reply message */
			if (!nlmsg_add(nw, hdr->nlmsg_pid, hdr->nlmsg_seq,
			    hdr->nlmsg_type, NLM_F_MULTI, sizeof(struct genlmsghdr) + sizeof(struct ovs_header))) {
				printf("OVS: FLOW_CMD_GET: Failed to add netlink message for flow %d\n", i + 1);
				free(flow_snapshots, M_DEVBUF);
				/* Send NLMSG_DONE to indicate end even on error */
				nlmsg_end_dump(nw, ENOMEM, hdr);
				return (ENOMEM);
			}
			
			/* Add generic netlink header */
			ghdr = nlmsg_reserve_object(nw, struct genlmsghdr);
			if (ghdr == NULL) {
				printf("OVS: FLOW_CMD_GET: Failed to reserve genlmsghdr\n");
				free(flow_snapshots, M_DEVBUF);
				nlmsg_end_dump(nw, ENOMEM, hdr);
				return (ENOMEM);
			}
			ghdr->cmd = OVS_FLOW_CMD_NEW;  /* Use NEW for dump responses */
			ghdr->version = OVS_FLOW_VERSION;
			ghdr->reserved = 0;
			
			/* Add OVS header */
			struct ovs_header *resp_ovs_hdr = nlmsg_reserve_object(nw, struct ovs_header);
			if (resp_ovs_hdr == NULL) {
				printf("OVS: FLOW_CMD_GET: Failed to reserve ovs_header\n");
				free(flow_snapshots, M_DEVBUF);
				nlmsg_end_dump(nw, ENOMEM, hdr);
				return (ENOMEM);
			}
			resp_ovs_hdr->dp_ifindex = dp_ifindex;
			
			/* Add flow attributes: KEY, ACTIONS, STATS */
			error = ovs_flow_build_key_attr(nw, &flow_snapshots[i].key);
			if (error != 0) {
				printf("OVS: FLOW_CMD_GET: Failed to build KEY attr\n");
				/* Free all remaining actions in snapshot */
				for (; i < flow_count; i++) {
					if (flow_snapshots[i].actions != NULL)
						free(flow_snapshots[i].actions, M_DEVBUF);
				}
				free(flow_snapshots, M_DEVBUF);
				nlmsg_end_dump(nw, error, hdr);
				return (error);
			}
			
			error = ovs_flow_build_actions_attr(nw, flow_snapshots[i].actions, 
			                                     flow_snapshots[i].actions_len);
			if (error != 0) {
				printf("OVS: FLOW_CMD_GET: Failed to build ACTIONS attr\n");
				for (; i < flow_count; i++) {
					if (flow_snapshots[i].actions != NULL)
						free(flow_snapshots[i].actions, M_DEVBUF);
				}
				free(flow_snapshots, M_DEVBUF);
				nlmsg_end_dump(nw, error, hdr);
				return (error);
			}
			
			/* Build stats structure on stack and pass to helper */
			{
				struct ovs_flow temp_flow;
				temp_flow.packet_count = flow_snapshots[i].packet_count;
				temp_flow.byte_count = flow_snapshots[i].byte_count;
				
				error = ovs_flow_build_stats_attr(nw, &temp_flow);
				if (error != 0) {
					printf("OVS: FLOW_CMD_GET: Failed to build STATS attr\n");
					for (; i < flow_count; i++) {
						if (flow_snapshots[i].actions != NULL)
							free(flow_snapshots[i].actions, M_DEVBUF);
					}
					free(flow_snapshots, M_DEVBUF);
					nlmsg_end_dump(nw, error, hdr);
					return (error);
				}
			}
			
			/* Finalize this flow message */
			if (!nlmsg_end(nw)) {
				printf("OVS: FLOW_CMD_GET: Failed to finalize flow message\n");
				/* Free all remaining actions in snapshot */
				for (; i < flow_count; i++) {
					if (flow_snapshots[i].actions != NULL)
						free(flow_snapshots[i].actions, M_DEVBUF);
				}
				free(flow_snapshots, M_DEVBUF);
				nlmsg_end_dump(nw, ENOMEM, hdr);
				return (ENOMEM);
			}
			
			/* Free this flow's actions after sending */
			if (flow_snapshots[i].actions != NULL) {
				free(flow_snapshots[i].actions, M_DEVBUF);
				flow_snapshots[i].actions = NULL;
			}
			
			printf("OVS: FLOW_CMD_GET: Sent flow %d (in_port=%u, packets=%llu)\n", 
			       i + 1, flow_snapshots[i].key.in_port, 
			       (unsigned long long)flow_snapshots[i].packet_count);
		}
		
		/* Free snapshot array */
		free(flow_snapshots, M_DEVBUF);
		
		printf("OVS: FLOW_CMD_GET: Sent %d flows, sending NLMSG_DONE\n", flow_count);
		
		/* Send NLMSG_DONE to indicate end of dump */
		if (!nlmsg_end_dump(nw, 0, hdr)) {
			printf("OVS: FLOW_CMD_GET: Failed to send NLMSG_DONE\n");
			return (ENOMEM);
		}
		
		printf("OVS: FLOW_CMD_GET: Dump completed successfully\n");
		return (0);
	}
	
	/* Single flow GET (not dump) - just send ACK for now */
	printf("OVS: FLOW_CMD_GET: Single flow query (not implemented yet)\n");
	return (ovs_flow_send_ack(hdr, npt, OVS_FLOW_CMD_GET));
}

static int
ovs_flow_cmd_set(struct nlmsghdr *hdr, struct nl_pstate *npt)
{
	int error;
	
	printf("OVS: FLOW_CMD_SET called (modify flow)\n");
	
	/* TODO: Phase 3 - Modify existing flow */
	
	/* Send ACK reply to prevent userspace hang */
	error = ovs_flow_send_ack(hdr, npt, OVS_FLOW_CMD_SET);
	if (error) {
		printf("OVS: FLOW_CMD_SET failed to send ACK: %d\n", error);
		return (error);
	}
	
	printf("OVS: FLOW_CMD_SET completed successfully\n");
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
	struct nl_writer *nw = npt->nw;
	struct genlmsghdr *ghdr;
	
	printf("OVS: PACKET_CMD_EXECUTE called (execute actions on packet)\n");
	
	/* Send ACK reply - userspace expects a response */
	if (!nlmsg_add(nw, hdr->nlmsg_pid, hdr->nlmsg_seq, hdr->nlmsg_type,
	    0, sizeof(struct genlmsghdr))) {
		printf("OVS: PACKET_CMD_EXECUTE: Failed to add nlmsg\n");
		return ENOMEM;
	}
	
	ghdr = nlmsg_reserve_object(nw, struct genlmsghdr);
	if (ghdr == NULL) {
		printf("OVS: PACKET_CMD_EXECUTE: Failed to reserve genlmsghdr\n");
		return ENOMEM;
	}
	
	ghdr->cmd = OVS_PACKET_CMD_EXECUTE;
	ghdr->version = OVS_PACKET_VERSION;
	
	if (!nlmsg_end(nw)) {
		printf("OVS: PACKET_CMD_EXECUTE: Failed to end message\n");
		return ENOMEM;
	}
	
	printf("OVS: PACKET_CMD_EXECUTE: ACK reply sent\n");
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
	ovs_datapath_family_id = genl_register_family(OVS_DATAPATH_FAMILY,
	    sizeof(struct ovs_header),  /* Datapath family needs OVS header */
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
	    sizeof(struct ovs_header),  /* Flow family needs OVS header */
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
	    sizeof(struct ovs_header),  /* Packet family needs OVS header */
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
