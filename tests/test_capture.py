#!/usr/bin/env python3
"""
Test actual packet capture (requires administrator/root privileges)
"""

import sys
import os
import time
import platform

def check_admin_privileges():
    """Check if running with admin privileges on Windows or root on Unix"""
    if platform.system() == "Windows":
        try:
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except:
            return False
    else:
        return os.geteuid() == 0

if not check_admin_privileges():
    print("ERROR: This test requires administrator privileges")
    if platform.system() == "Windows":
        print("Usage: Right-click Command Prompt -> Run as Administrator")
        print("Then run: python test_capture.py")
    else:
        print("Usage: sudo python3 test_capture.py")
    sys.exit(1)

from network.packet_capture import PacketCapture

print("="*60)
print("Testing Live Packet Capture")
print("="*60)

# Test scapy configuration first
from scapy.all import conf
print(f"Platform: {platform.system()}")
print(f"L2socket available: {'✅' if '_NotAvailableSocket' not in str(conf.L2socket) else '❌'}")
print(f"L3socket available: {'✅' if conf.L3socket else '❌'}")

# Choose interface based on platform
if platform.system() == "Windows":
    interface = None  # Let it auto-detect for Windows
    print("\nStarting capture on Windows (auto-detect interface) for 10 seconds...")
    print("Generate some traffic: ping 8.8.8.8 or browse the web\n")
else:
    interface = 'lo'
    print("\nStarting capture on 'lo' interface for 10 seconds...")
    print("Generate some traffic by running: ping 127.0.0.1 -c 5\n")

try:
    capture = PacketCapture(interface)
    capture.start()

    print("Capturing...")
    time.sleep(10)

    capture.stop()

    packets = capture.get_packets()
    print(f"\nCaptured {len(packets)} packet(s):\n")

    for i, packet in enumerate(packets[:10], 1):  # Show first 10
        mode = packet.get('capture_mode', 'Unknown')
        print(f"{i}. [{packet['protocol']}] {packet['src']} → {packet['dst']} (Mode: {mode})")
        print(f"   Time: {packet['time']}, Length: {packet['length']} bytes")
        print(f"   Direction: {packet['direction']}")
        print(f"   Info: {packet['info']}")
        if 'src_mac' in packet:
            print(f"   MAC: {packet['src_mac']} → {packet['dst_mac']}")
        print()

    if len(packets) > 10:
        print(f"... and {len(packets) - 10} more packets")

    print("\n✅ Packet capture working successfully!")
    
    # Show capture mode summary
    l2_count = sum(1 for p in packets if p.get('capture_mode') == 'L2')
    l3_count = sum(1 for p in packets if p.get('capture_mode') == 'L3')
    
    if l2_count > 0:
        print(f"📊 Layer 2 packets (Full capture): {l2_count}")
    if l3_count > 0:
        print(f"📊 Layer 3 packets (IP only): {l3_count}")

except Exception as e:
    print(f"\n❌ Error: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)
