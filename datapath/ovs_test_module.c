/*-
 * OVS Netlink Test Module for FreeBSD
 * 
 * Purpose: Validate FreeBSD netlink accepts OVS family registration
 *          before implementing full datapath.
 * 
 * Test: Register "ovs_test" genetlink family with one simple command
 * 
 * Compile on FreeBSD:
 *   make
 * 
 * Load:
 *   kldload ./ovs_test.ko
 * 
 * Verify:
 *   dmesg | tail
 *   # Should see: "OVS: Test module loaded successfully!"
 * 
 * Unload:
 *   kldunload ovs_test
 */

#include <sys/param.h>
#include <sys/types.h>
#include <sys/errno.h>
#include <sys/module.h>
#include <sys/kernel.h>
#include <sys/systm.h>
#include <sys/malloc.h>
#include <netlink/netlink.h>
#include <netlink/netlink_ctl.h>
#include <netlink/netlink_generic.h>

/* Module name and family name */
#define OVS_TEST_FAMILY_NAME	"ovs_test"

/* Command numbers */
#define OVS_TEST_CMD_PING	1
#define OVS_TEST_CMD_ECHO	2

/* Attribute numbers */
#define OVS_TEST_ATTR_MSG	1
#define OVS_TEST_ATTR_MAX	10

/* Module state */
static uint32_t ovs_test_family_id = 0;

/*
 * Command handler: PING
 * 
 * What it does: Just logs that it received a ping
 * Purpose: Test that command routing works
 */
static int
ovs_test_cmd_ping(struct nlmsghdr *hdr, struct nl_pstate *npt)
{
	printf("OVS TEST: Received PING command from pid=%u\n", hdr->nlmsg_pid);
	
	/* In real datapath, you'd parse attributes and send response here */
	/* For test, just return success */
	return (0);
}

/*
 * Command handler: ECHO
 * 
 * What it does: Logs that it received an echo
 * Purpose: Test multiple command registration
 */
static int
ovs_test_cmd_echo(struct nlmsghdr *hdr, struct nl_pstate *npt)
{
	printf("OVS TEST: Received ECHO command from pid=%u\n", hdr->nlmsg_pid);
	return (0);
}

/*
 * Command definitions
 * 
 * This array defines all commands this family supports
 * Real OVS will have: NEW, DEL, GET, SET for datapaths, ports, flows
 */
static const struct genl_cmd ovs_test_cmds[] = {
	{
		.cmd_num = OVS_TEST_CMD_PING,
		.cmd_name = "PING",
		.cmd_cb = ovs_test_cmd_ping,
		.cmd_flags = GENL_CMD_CAP_DO,
	},
	{
		.cmd_num = OVS_TEST_CMD_ECHO,
		.cmd_name = "ECHO",
		.cmd_cb = ovs_test_cmd_echo,
		.cmd_flags = GENL_CMD_CAP_DO,
	},
};

/*
 * Module load function
 * 
 * This runs when: kldload ovs_test.ko
 */
static int
ovs_test_load(void)
{
	/* Step 1: Register genetlink family */
	printf("OVS TEST: Registering family '%s'...\n", OVS_TEST_FAMILY_NAME);
	
	ovs_test_family_id = genl_register_family(
		OVS_TEST_FAMILY_NAME,	/* Family name */
		0,			/* Header size (0 = no custom header) */
		1,			/* Version */
		OVS_TEST_ATTR_MAX	/* Max attribute number */
	);
	
	if (ovs_test_family_id == 0) {
		printf("OVS TEST: FAILED to register family\n");
		return (EINVAL);
	}
	
	printf("OVS TEST: Family registered with ID %u\n", ovs_test_family_id);
	
	/* Step 2: Register commands */
	printf("OVS TEST: Registering %zu commands...\n", nitems(ovs_test_cmds));
	
	if (!genl_register_cmds(OVS_TEST_FAMILY_NAME, ovs_test_cmds, 
				nitems(ovs_test_cmds))) {
		printf("OVS TEST: FAILED to register commands\n");
		genl_unregister_family(OVS_TEST_FAMILY_NAME);
		return (EINVAL);
	}
	
	printf("OVS TEST: Commands registered successfully\n");
	
	/* Step 3: Success! */
	printf("========================================\n");
	printf("OVS: Test module loaded successfully!\n");
	printf("  Family: %s (ID %u)\n", OVS_TEST_FAMILY_NAME, ovs_test_family_id);
	printf("  Commands: PING, ECHO\n");
	printf("========================================\n");
	printf("\nNext steps:\n");
	printf("  1. Check family exists: genl-ctrl-list (if available)\n");
	printf("  2. Send test command from userspace\n");
	printf("  3. Verify handler runs: dmesg | grep 'OVS TEST'\n");
	printf("\n");
	
	return (0);
}

/*
 * Module unload function
 * 
 * This runs when: kldunload ovs_test
 */
static int
ovs_test_unload(void)
{
	printf("OVS TEST: Unregistering family '%s'...\n", OVS_TEST_FAMILY_NAME);
	
	if (!genl_unregister_family(OVS_TEST_FAMILY_NAME)) {
		printf("OVS TEST: WARNING - unregister failed\n");
		/* Don't fail unload, just warn */
	}
	
	printf("OVS TEST: Module unloaded\n");
	return (0);
}

/*
 * Module event handler
 * 
 * Kernel calls this for MOD_LOAD, MOD_UNLOAD, etc.
 */
static int
ovs_test_loader(module_t mod __unused, int what, void *priv __unused)
{
	int error = 0;
	
	switch (what) {
	case MOD_LOAD:
		error = ovs_test_load();
		break;
		
	case MOD_UNLOAD:
		error = ovs_test_unload();
		break;
		
	default:
		error = EOPNOTSUPP;
		break;
	}
	
	return (error);
}

/*
 * Module metadata
 */
static moduledata_t ovs_test_mod = {
	"ovs_test",		/* Module name */
	ovs_test_loader,	/* Event handler */
	NULL			/* Extra data */
};

/*
 * Module registration macros
 * 
 * DECLARE_MODULE: Registers module with kernel
 * MODULE_DEPEND: Declares dependency on netlink module
 * MODULE_VERSION: Module version number
 */
DECLARE_MODULE(ovs_test, ovs_test_mod, SI_SUB_PSEUDO, SI_ORDER_ANY);
MODULE_DEPEND(ovs_test, netlink, 1, 1, 1);
MODULE_VERSION(ovs_test, 1);