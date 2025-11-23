#!/usr/bin/env python3
"""
Test script to verify all modules are working correctly
"""

import sys
import os

# Color codes for terminal output
GREEN = '\033[92m'
RED = '\033[91m'
BLUE = '\033[94m'
YELLOW = '\033[93m'
RESET = '\033[0m'

def test_imports():
    """Test all module imports"""
    print(f"\n{BLUE}{'='*60}{RESET}")
    print(f"{BLUE}Testing Module Imports{RESET}")
    print(f"{BLUE}{'='*60}{RESET}\n")

    tests_passed = 0
    tests_total = 0

    # Test config
    tests_total += 1
    try:
        import config
        print(f"{GREEN}✓{RESET} config module")
        tests_passed += 1
    except Exception as e:
        print(f"{RED}✗{RESET} config module: {e}")

    # Test GUI modules
    tests_total += 1
    try:
        from gui import MainWindow, InterfaceSelector, PacketViewer, PacketDetails
        print(f"{GREEN}✓{RESET} GUI modules")
        tests_passed += 1
    except Exception as e:
        print(f"{RED}✗{RESET} GUI modules: {e}")

    # Test network modules
    tests_total += 1
    try:
        from network import InterfaceManager, PacketCapture, PacketAnalyzer
        print(f"{GREEN}✓{RESET} Network modules")
        tests_passed += 1
    except Exception as e:
        print(f"{RED}✗{RESET} Network modules: {e}")

    # Test model modules
    tests_total += 1
    try:
        from models import PacketModel, InterfaceModel
        print(f"{GREEN}✓{RESET} Model modules")
        tests_passed += 1
    except Exception as e:
        print(f"{RED}✗{RESET} Model modules: {e}")

    # Test utility modules
    tests_total += 1
    try:
        from utils import GeoLocator, FileHandler, EncryptionDetector
        print(f"{GREEN}✓{RESET} Utility modules")
        tests_passed += 1
    except Exception as e:
        print(f"{RED}✗{RESET} Utility modules: {e}")

    print(f"\n{BLUE}Import Tests: {tests_passed}/{tests_total} passed{RESET}")
    return tests_passed == tests_total

def test_interface_manager():
    """Test interface detection"""
    print(f"\n{BLUE}{'='*60}{RESET}")
    print(f"{BLUE}Testing Interface Manager{RESET}")
    print(f"{BLUE}{'='*60}{RESET}\n")

    try:
        from network.interface_manager import InterfaceManager

        manager = InterfaceManager()
        interfaces = manager.get_interfaces()

        print(f"Found {len(interfaces)} network interface(s):\n")

        for iface in interfaces:
            print(f"  • {iface['name']}")
            print(f"    IP: {iface.get('ip', 'N/A')}")
            print(f"    MAC: {iface.get('mac', 'N/A')}")
            print(f"    Status: {GREEN + 'UP' + RESET if iface.get('is_up') else RED + 'DOWN' + RESET}")
            print()

        print(f"{GREEN}✓{RESET} Interface detection working\n")
        return True
    except Exception as e:
        print(f"{RED}✗{RESET} Interface detection failed: {e}\n")
        import traceback
        traceback.print_exc()
        return False

def test_packet_capture():
    """Test packet capture initialization"""
    print(f"\n{BLUE}{'='*60}{RESET}")
    print(f"{BLUE}Testing Packet Capture{RESET}")
    print(f"{BLUE}{'='*60}{RESET}\n")

    try:
        from network.packet_capture import PacketCapture

        capture = PacketCapture('lo')
        print(f"  Interface: {capture.interface}")
        print(f"  Local IP: {capture.local_ip}")
        print(f"  Status: {capture.is_running}")

        print(f"\n{GREEN}✓{RESET} Packet capture initialization working\n")
        return True
    except Exception as e:
        print(f"{RED}✗{RESET} Packet capture initialization failed: {e}\n")
        import traceback
        traceback.print_exc()
        return False

def test_gui():
    """Test GUI initialization"""
    print(f"\n{BLUE}{'='*60}{RESET}")
    print(f"{BLUE}Testing GUI Initialization{RESET}")
    print(f"{BLUE}{'='*60}{RESET}\n")

    try:
        # Set offscreen platform for testing
        os.environ['QT_QPA_PLATFORM'] = 'offscreen'

        from PyQt5.QtWidgets import QApplication
        from gui import MainWindow

        app = QApplication([])
        main_window = MainWindow()

        print(f"  Window title: {main_window.windowTitle()}")
        print(f"  Window size: {main_window.width()}x{main_window.height()}")
        print(f"  Pages: Interface Selector, Packet Viewer")

        app.quit()

        print(f"\n{GREEN}✓{RESET} GUI initialization working\n")
        return True
    except Exception as e:
        print(f"{RED}✗{RESET} GUI initialization failed: {e}\n")
        import traceback
        traceback.print_exc()
        return False

def test_file_handler():
    """Test file export functionality"""
    print(f"\n{BLUE}{'='*60}{RESET}")
    print(f"{BLUE}Testing File Handler{RESET}")
    print(f"{BLUE}{'='*60}{RESET}\n")

    try:
        from utils.file_handler import FileHandler

        # Create test packets
        test_packets = [
            {
                'time': '12:34:56.789',
                'src': '192.168.1.100',
                'dst': '8.8.8.8',
                'protocol': 'TCP',
                'length': 60,
                'direction': 'outgoing',
                'src_port': 45678,
                'dst_port': 443,
                'flags': 'SYN',
                'ttl': 64,
                'info': '45678 → 443 [SYN]'
            }
        ]

        test_file = '/tmp/test_packet_capture.txt'
        FileHandler.save_packets_to_txt(test_packets, test_file)

        if os.path.exists(test_file):
            size = os.path.getsize(test_file)
            print(f"  Created test file: {test_file}")
            print(f"  File size: {size} bytes")
            os.remove(test_file)
            print(f"  Test file cleaned up")

        print(f"\n{GREEN}✓{RESET} File export working\n")
        return True
    except Exception as e:
        print(f"{RED}✗{RESET} File export failed: {e}\n")
        import traceback
        traceback.print_exc()
        return False

def main():
    """Run all tests"""
    print(f"\n{BLUE}{'='*60}{RESET}")
    print(f"{BLUE}Network Packet Analyzer - Module Tests{RESET}")
    print(f"{BLUE}{'='*60}{RESET}")

    results = []

    results.append(("Imports", test_imports()))
    results.append(("Interface Manager", test_interface_manager()))
    results.append(("Packet Capture", test_packet_capture()))
    results.append(("GUI", test_gui()))
    results.append(("File Handler", test_file_handler()))

    # Summary
    print(f"\n{BLUE}{'='*60}{RESET}")
    print(f"{BLUE}Test Summary{RESET}")
    print(f"{BLUE}{'='*60}{RESET}\n")

    passed = sum(1 for _, result in results if result)
    total = len(results)

    for test_name, result in results:
        status = f"{GREEN}PASS{RESET}" if result else f"{RED}FAIL{RESET}"
        print(f"  {test_name:.<40} [{status}]")

    print(f"\n{BLUE}Total: {passed}/{total} tests passed{RESET}\n")

    if passed == total:
        print(f"{GREEN}✅ All tests passed! The application is ready to use.{RESET}")
        print(f"\n{YELLOW}To run the application:{RESET}")
        print(f"  sudo python3 main.py")
        print(f"  or")
        print(f"  sudo ./run.sh\n")
        return 0
    else:
        print(f"{RED}❌ Some tests failed. Please check the errors above.{RESET}\n")
        return 1

if __name__ == "__main__":
    sys.exit(main())
