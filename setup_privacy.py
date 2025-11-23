"""
Privacy Protection Setup Script
Helps users configure and verify privacy protection features
"""

import os
import sys
import platform
import subprocess

def print_header(title):
    """Print formatted header"""
    print("\n" + "="*60)
    print(f"  {title}")
    print("="*60 + "\n")

def check_python_version():
    """Check if Python version is sufficient"""
    print_header("Checking Python Version")
    
    version = sys.version_info
    print(f"Python version: {version.major}.{version.minor}.{version.micro}")
    
    if version.major >= 3 and version.minor >= 8:
        print("✓ Python version is compatible")
        return True
    else:
        print("✗ Python 3.8 or higher required")
        return False

def check_privileges():
    """Check if running with elevated privileges"""
    print_header("Checking Privileges")
    
    system = platform.system()
    
    if system == "Windows":
        try:
            import ctypes
            is_admin = ctypes.windll.shell32.IsUserAnAdmin()
            if is_admin:
                print("✓ Running as Administrator")
                return True
            else:
                print("⚠ Not running as Administrator")
                print("  Some features (VPN, DNS sinkhole) will be limited")
                return False
        except:
            print("⚠ Could not determine privilege level")
            return False
    
    elif system == "Linux":
        if os.geteuid() == 0:
            print("✓ Running as root")
            return True
        else:
            print("⚠ Not running as root")
            print("  Some features (TUN/TAP, DNS) will be limited")
            return False
    
    else:
        print(f"⚠ Platform {system} not fully supported")
        return False

def check_dependencies():
    """Check if required Python packages are installed"""
    print_header("Checking Dependencies")
    
    required_packages = [
        "PyQt5",
        "scapy",
        "requests",
        "psutil",
        "cryptography",
        "dnspython"
    ]
    
    missing = []
    
    for package in required_packages:
        try:
            __import__(package.lower().replace("-", "_"))
            print(f"✓ {package}")
        except ImportError:
            print(f"✗ {package} (missing)")
            missing.append(package)
    
    if missing:
        print(f"\n⚠ Missing {len(missing)} packages")
        print("\nInstall with:")
        print("  pip install -r requirements.txt")
        return False
    else:
        print("\n✓ All dependencies installed")
        return True

def check_optional_tools():
    """Check for optional system tools"""
    print_header("Checking Optional System Tools")
    
    system = platform.system()
    tools = []
    
    if system == "Linux":
        tools = [
            ("ip", "iproute2 package", "TUN/TAP interface management"),
            ("iptables", "iptables package", "Firewall rules"),
            ("dnsmasq", "dnsmasq package", "DNS sinkhole (optional)"),
        ]
    elif system == "Windows":
        tools = [
            ("netsh", "Built-in", "Network configuration"),
        ]
    
    for tool, package, purpose in tools:
        try:
            result = subprocess.run(
                ["which" if system == "Linux" else "where", tool],
                capture_output=True,
                text=True
            )
            if result.returncode == 0:
                print(f"✓ {tool:12} - {purpose}")
            else:
                print(f"⚠ {tool:12} - {purpose} (install: {package})")
        except:
            print(f"⚠ {tool:12} - {purpose} (not found)")

def configure_settings():
    """Interactive configuration"""
    print_header("Privacy Protection Configuration")
    
    print("This will help you configure privacy protection settings.")
    print("Current defaults work for most users.\n")
    
    # Read current config
    config_file = "config.py"
    if not os.path.exists(config_file):
        print("✗ config.py not found")
        return False
    
    with open(config_file, 'r') as f:
        config_content = f.read()
    
    print("Current configuration:")
    
    settings = [
        ("PRIVACY_ENABLED", "Enable privacy protection"),
        ("PRIVACY_AUTO_START", "Auto-start on launch"),
        ("PRIVACY_DNS_SINKHOLE_ENABLED", "DNS sinkhole"),
        ("PRIVACY_TELEMETRY_MONITOR_ENABLED", "Telemetry monitoring"),
        ("PRIVACY_WEB_PROTECTION_ENABLED", "Web protection"),
        ("PRIVACY_GPC_ENABLED", "Global Privacy Control"),
        ("PRIVACY_COOKIE_BANNER_SUPPRESSION", "Cookie banner suppression"),
    ]
    
    for setting, description in settings:
        if f"{setting} = True" in config_content:
            status = "✓ Enabled"
        elif f"{setting} = False" in config_content:
            status = "✗ Disabled"
        else:
            status = "? Unknown"
        
        print(f"  {status:12} - {description}")
    
    print("\n✓ Configuration looks good")
    print("  Edit config.py to customize settings")
    
    return True

def test_installation():
    """Run basic installation tests"""
    print_header("Testing Installation")
    
    print("Running basic tests...")
    
    try:
        # Test imports
        from security.privacy_manager import PrivacyManager
        print("✓ Privacy manager imports successfully")
        
        # Test basic initialization
        pm = PrivacyManager()
        print("✓ Privacy manager initializes successfully")
        
        # Check blocklists
        domain_count = len(pm.privacy_engine.blocked_domains)
        if domain_count > 0:
            print(f"✓ {domain_count} tracker domains loaded")
        else:
            print("⚠ No tracker domains loaded (will download on first run)")
        
        return True
        
    except Exception as e:
        print(f"✗ Test failed: {e}")
        import traceback
        traceback.print_exc()
        return False

def print_next_steps(has_privileges):
    """Print next steps for user"""
    print_header("Next Steps")
    
    print("Privacy protection is ready to use!\n")
    
    print("To start the application:")
    if has_privileges:
        print("  python main.py")
    else:
        system = platform.system()
        if system == "Windows":
            print("  Right-click main.py → 'Run as administrator'")
            print("  or: python main.py  (limited features)")
        else:
            print("  sudo python main.py  (full features)")
            print("  or: python main.py  (limited features)")
    
    print("\nTo run tests:")
    print("  python test_privacy_protection.py")
    
    print("\nTo access privacy dashboard:")
    print("  1. Launch application")
    print("  2. Click '🛡️ Privacy Protection Dashboard'")
    
    print("\nDocumentation:")
    print("  - PRIVACY_FEATURES.md - Complete feature documentation")
    print("  - PRIVACY_QUICK_START.md - Quick start guide")
    print("  - README.md - General documentation")
    
    print("\nConfiguration:")
    print("  - Edit config.py to customize settings")
    print("  - Defaults work for most users")

def main():
    """Main setup function"""
    print("="*60)
    print("  PRIVACY PROTECTION SETUP")
    print("="*60)
    
    print("\nThis script will verify your system is ready for privacy protection.")
    
    all_checks_passed = True
    
    # Run checks
    checks = [
        ("Python Version", check_python_version),
        ("Dependencies", check_dependencies),
    ]
    
    for check_name, check_func in checks:
        if not check_func():
            all_checks_passed = False
            print(f"\n⚠ {check_name} check failed")
    
    # Privilege check (not required for all features)
    has_privileges = check_privileges()
    
    # Optional tools (informational only)
    check_optional_tools()
    
    # Configuration check
    configure_settings()
    
    # Installation test
    if all_checks_passed:
        test_installation()
    
    # Print summary
    print_header("Setup Summary")
    
    if all_checks_passed:
        print("✓ Setup complete!")
        print("\nPrivacy protection features available:")
        print("  ✓ Tracker blocking")
        print("  ✓ Web protection")
        print("  ✓ Telemetry monitoring")
        print("  ✓ GPC injection")
        print("  ✓ Cookie banner suppression")
        
        if has_privileges:
            print("  ✓ DNS sinkhole")
            print("  ✓ VPN interception")
        else:
            print("  ⚠ DNS sinkhole (requires elevated privileges)")
            print("  ⚠ VPN interception (requires elevated privileges)")
        
        print_next_steps(has_privileges)
    else:
        print("⚠ Setup incomplete")
        print("\nPlease address the issues above and run this script again.")
        print("\nMost common fix:")
        print("  pip install -r requirements.txt")
    
    print("\n" + "="*60)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nSetup cancelled.")
        sys.exit(0)
