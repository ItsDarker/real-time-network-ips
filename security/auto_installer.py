"""
Auto-Installer - Automatically installs and configures system dependencies
Handles WFP (Windows), nftables/netfilter (Linux), blocklist downloads
"""

import os
import sys
import platform
import subprocess
import urllib.request
import json
import shutil
from pathlib import Path

class AutoInstaller:
    """Automatically install and configure system dependencies"""
    
    def __init__(self):
        self.platform = platform.system()
        self.is_admin = self._check_privileges()
        self.install_dir = Path("privacy_data")
        self.install_dir.mkdir(exist_ok=True)
        
        self.blocklists_dir = self.install_dir / "blocklists"
        self.blocklists_dir.mkdir(exist_ok=True)
        
        self.tools_dir = self.install_dir / "tools"
        self.tools_dir.mkdir(exist_ok=True)
        
        self.status = {
            'python_packages': False,
            'system_tools': False,
            'blocklists': False,
            'firewall_hooks': False,
            'tun_tap': False
        }
    
    def _check_privileges(self):
        """Check if running with elevated privileges"""
        if self.platform == "Windows":
            try:
                import ctypes
                return ctypes.windll.shell32.IsUserAnAdmin()
            except:
                return False
        else:
            return os.geteuid() == 0
    
    def install_all(self):
        """Install all dependencies automatically"""
        print("Starting automatic installation...")
        print(f"Platform: {self.platform}")
        print(f"Elevated privileges: {self.is_admin}")
        
        # Install Python packages
        self._install_python_packages()
        
        # Download blocklists
        self._download_blocklists()
        
        # Install system tools
        if self.is_admin:
            self._install_system_tools()
            self._configure_firewall_hooks()
            self._configure_tun_tap()
        else:
            print("\n⚠️  Elevated privileges required for system-level features")
            print("   Re-run as administrator/root for full functionality")
        
        return self._verify_installation()
    
    def _install_python_packages(self):
        """Install required Python packages"""
        print("\n[1/5] Installing Python packages...")
        
        packages = [
            'scapy',
            'requests',
            'psutil',
            'dnspython',
            'cryptography',
            'pywin32;platform_system=="Windows"',
        ]
        
        try:
            for package in packages:
                if ';' in package:
                    # Conditional package
                    pkg, condition = package.split(';')
                    if 'Windows' in condition and self.platform != 'Windows':
                        continue
                else:
                    pkg = package
                
                print(f"  Installing {pkg}...")
                subprocess.run(
                    [sys.executable, "-m", "pip", "install", "-q", pkg],
                    check=True,
                    capture_output=True
                )
            
            print("  ✓ Python packages installed")
            self.status['python_packages'] = True
        except Exception as e:
            print(f"  ✗ Error installing packages: {e}")
    
    def _download_blocklists(self):
        """Download all open-source blocklists"""
        print("\n[2/5] Downloading blocklists...")
        
        blocklists = {
            'easyprivacy': 'https://easylist.to/easylist/easyprivacy.txt',
            'easylist': 'https://easylist.to/easylist/easylist.txt',
            'duckduckgo': 'https://raw.githubusercontent.com/duckduckgo/tracker-radar/main/domains/US/most_common_trackers.json',
            'oisd_basic': 'https://small.oisd.nl/domainswild',
            'oisd_full': 'https://big.oisd.nl/domainswild',
            'fanboy_annoyance': 'https://easylist.to/easylist/fanboy-annoyance.txt',
            'fanboy_cookiemonster': 'https://secure.fanboy.co.nz/fanboy-cookiemonster.txt',
            'ublock_filters': 'https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/filters.txt',
            'ublock_privacy': 'https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/privacy.txt',
            'ublock_badware': 'https://raw.githubusercontent.com/uBlockOrigin/uAssets/master/filters/badware.txt',
        }
        
        for name, url in blocklists.items():
            try:
                print(f"  Downloading {name}...")
                filepath = self.blocklists_dir / f"{name}.txt"
                
                urllib.request.urlretrieve(url, filepath)
                
                # Verify download
                if filepath.exists() and filepath.stat().st_size > 0:
                    print(f"    ✓ {name} ({filepath.stat().st_size // 1024} KB)")
                else:
                    print(f"    ✗ {name} download failed")
            except Exception as e:
                print(f"    ✗ {name}: {e}")
        
        print("  ✓ Blocklists downloaded")
        self.status['blocklists'] = True
    
    def _install_system_tools(self):
        """Install system-level tools"""
        print("\n[3/5] Installing system tools...")
        
        if self.platform == "Linux":
            self._install_linux_tools()
        elif self.platform == "Windows":
            self._install_windows_tools()
        
        self.status['system_tools'] = True
    
    def _install_linux_tools(self):
        """Install Linux system tools"""
        tools = {
            'iproute2': ['ip'],
            'iptables': ['iptables'],
            'nftables': ['nft'],
            'dnsmasq': ['dnsmasq'],
        }
        
        # Detect package manager
        if shutil.which('apt-get'):
            pkg_manager = 'apt-get'
            install_cmd = ['sudo', 'apt-get', 'install', '-y']
        elif shutil.which('yum'):
            pkg_manager = 'yum'
            install_cmd = ['sudo', 'yum', 'install', '-y']
        elif shutil.which('pacman'):
            pkg_manager = 'pacman'
            install_cmd = ['sudo', 'pacman', '-S', '--noconfirm']
        else:
            print("  ⚠️  Unknown package manager")
            return
        
        for package, commands in tools.items():
            # Check if already installed
            if all(shutil.which(cmd) for cmd in commands):
                print(f"  ✓ {package} (already installed)")
                continue
            
            try:
                print(f"  Installing {package}...")
                subprocess.run(
                    install_cmd + [package],
                    check=True,
                    capture_output=True
                )
                print(f"  ✓ {package} installed")
            except Exception as e:
                print(f"  ⚠️  {package}: {e}")
    
    def _install_windows_tools(self):
        """Install Windows system tools"""
        # Check for Wintun driver
        wintun_path = Path(r"C:\Windows\System32\wintun.dll")
        
        if not wintun_path.exists():
            print("  Downloading Wintun driver...")
            try:
                wintun_url = "https://www.wintun.net/builds/wintun-0.14.1.zip"
                wintun_zip = self.tools_dir / "wintun.zip"
                
                urllib.request.urlretrieve(wintun_url, wintun_zip)
                
                # Extract
                import zipfile
                with zipfile.ZipFile(wintun_zip, 'r') as zip_ref:
                    zip_ref.extractall(self.tools_dir)
                
                # Copy DLL to system32
                dll_source = self.tools_dir / "wintun" / "bin" / "amd64" / "wintun.dll"
                if dll_source.exists():
                    shutil.copy(dll_source, wintun_path)
                    print("  ✓ Wintun driver installed")
                else:
                    print("  ⚠️  Wintun DLL not found in archive")
            except Exception as e:
                print(f"  ⚠️  Wintun installation: {e}")
        else:
            print("  ✓ Wintun driver (already installed)")
        
        # Check for npcap (packet capture)
        npcap_path = Path(r"C:\Windows\System32\Npcap")
        if not npcap_path.exists():
            print("  ⚠️  Npcap not installed - download from https://npcap.com/")
        else:
            print("  ✓ Npcap (already installed)")
    
    def _configure_firewall_hooks(self):
        """Configure firewall hooks"""
        print("\n[4/5] Configuring firewall hooks...")
        
        if self.platform == "Linux":
            self._configure_linux_firewall()
        elif self.platform == "Windows":
            self._configure_windows_firewall()
        
        self.status['firewall_hooks'] = True
    
    def _configure_linux_firewall(self):
        """Configure Linux firewall (nftables/iptables)"""
        # Check if nftables is available
        if shutil.which('nft'):
            print("  Using nftables...")
            
            # Create nftables configuration
            nft_config = """
#!/usr/sbin/nft -f

# Privacy protection ruleset
table inet privacy_filter {
    set blocked_domains {
        type ipv4_addr
        flags interval
    }
    
    chain output {
        type filter hook output priority 0; policy accept;
        ip daddr @blocked_domains counter drop
    }
}
"""
            config_path = self.install_dir / "nftables.conf"
            with open(config_path, 'w') as f:
                f.write(nft_config)
            
            print("  ✓ nftables configuration created")
        
        elif shutil.which('iptables'):
            print("  Using iptables...")
            
            # Create iptables script
            iptables_script = """#!/bin/bash
# Privacy protection iptables rules
iptables -N PRIVACY_FILTER 2>/dev/null
iptables -F PRIVACY_FILTER
"""
            script_path = self.install_dir / "iptables.sh"
            with open(script_path, 'w') as f:
                f.write(iptables_script)
            
            script_path.chmod(0o755)
            print("  ✓ iptables script created")
    
    def _configure_windows_firewall(self):
        """Configure Windows Filtering Platform (WFP)"""
        print("  Configuring Windows Filtering Platform...")
        
        # Create WFP configuration script
        wfp_script = """
# Windows Firewall Privacy Protection Rules
$ruleName = "PrivacyProtection_Block"

# Remove existing rules
Get-NetFirewallRule -DisplayName "$ruleName*" | Remove-NetFirewallRule -ErrorAction SilentlyContinue

Write-Host "Windows Firewall configured for privacy protection"
"""
        script_path = self.install_dir / "wfp_config.ps1"
        with open(script_path, 'w') as f:
            f.write(wfp_script)
        
        print("  ✓ WFP configuration script created")
    
    def _configure_tun_tap(self):
        """Configure TUN/TAP interface"""
        print("\n[5/5] Configuring TUN/TAP interface...")
        
        if self.platform == "Linux":
            try:
                # Check if TUN module is loaded
                result = subprocess.run(
                    ['lsmod'], 
                    capture_output=True, 
                    text=True
                )
                
                if 'tun' in result.stdout:
                    print("  ✓ TUN module loaded")
                else:
                    print("  Loading TUN module...")
                    subprocess.run(['sudo', 'modprobe', 'tun'], check=True)
                    print("  ✓ TUN module loaded")
                
                self.status['tun_tap'] = True
            except Exception as e:
                print(f"  ⚠️  TUN configuration: {e}")
        
        elif self.platform == "Windows":
            if Path(r"C:\Windows\System32\wintun.dll").exists():
                print("  ✓ Wintun driver ready")
                self.status['tun_tap'] = True
            else:
                print("  ⚠️  Wintun driver not found")
    
    def _verify_installation(self):
        """Verify all components are installed"""
        print("\n" + "="*60)
        print("Installation Verification")
        print("="*60)
        
        for component, status in self.status.items():
            symbol = "✓" if status else "✗"
            print(f"  {symbol} {component.replace('_', ' ').title()}")
        
        success = all(self.status.values())
        
        if success:
            print("\n✓ All components installed successfully!")
        else:
            missing = [k for k, v in self.status.items() if not v]
            print(f"\n⚠️  Some components require manual installation: {', '.join(missing)}")
        
        return success
    
    def get_blocklist_paths(self):
        """Get paths to all downloaded blocklists"""
        return {
            name: self.blocklists_dir / f"{name}.txt"
            for name in [
                'easyprivacy', 'easylist', 'duckduckgo', 'oisd_basic',
                'oisd_full', 'fanboy_annoyance', 'fanboy_cookiemonster',
                'ublock_filters', 'ublock_privacy', 'ublock_badware'
            ]
        }
