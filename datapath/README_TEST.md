# OVS NetLink Test Module for FreeBSD

## Purpose
Validate that FreeBSD's netlink accepts OVS family registration before implementing the full datapath.

## Files
- `ovs_test_module.c` - Test kernel module (~180 lines)
- `Makefile` - Build configuration

## Build and Test on FreeBSD

### 1. Transfer files to FreeBSD node
```bash
# From your Mac
cd /Users/srikanthsiddamsetty/OVS/ovs/datapath/freebsd
scp ovs_test_module.c Makefile root@192.168.116.17:/root/ovs_test/
```

### 2. Compile on FreeBSD
```bash
# On FreeBSD (192.168.116.17)
ssh root@192.168.116.17
cd /root/ovs_test
make
# Should create: ovs_test.ko
```

### 3. Load the module
```bash
kldload ./ovs_test.ko
```

**Expected output in dmesg:**
```
OVS TEST: Registering family 'ovs_test'...
OVS TEST: Family registered with ID 16
OVS TEST: Registering 2 commands...
OVS TEST: Commands registered successfully
========================================
OVS: Test module loaded successfully!
  Family: ovs_test (ID 16)
  Commands: PING, ECHO
========================================
```

### 4. Verify module loaded
```bash
kldstat | grep ovs_test
# Should show: ovs_test.ko
```

### 5. Check kernel log
```bash
dmesg | grep "OVS TEST"
# Should see registration messages
```

### 6. Unload module
```bash
kldunload ovs_test
dmesg | tail
# Should see: "OVS TEST: Module unloaded"
```

## What This Tests

✅ FreeBSD netlink accepts OVS family registration  
✅ `genl_register_family()` works for OVS  
✅ `genl_register_cmds()` works for OVS  
✅ Multiple command handlers can be registered  
✅ Module loading/unloading works  

## Troubleshooting

### Module fails to load
```bash
dmesg | tail -20
# Check for error messages
```

### "netlink module not loaded"
```bash
kldstat | grep netlink
# If not shown, netlink is built-in (this is fine)
```

### Compilation errors
Make sure you're compiling on FreeBSD 14.0+, not macOS.

## Next Steps

Once this test passes:
1. ✅ Netlink path validated
2. ✅ Ready to implement real OVS datapath
3. Start with `datapath_freebsd.c` using the same registration pattern

## Success Criteria

**PASS if:**
- Module loads without errors
- `dmesg` shows "OVS: Test module loaded successfully!"
- Module unloads cleanly

**This means:** FreeBSD netlink is ready for OVS! 🎉
