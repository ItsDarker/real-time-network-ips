"""
Firewall Integration - Windows WFP and Linux nftables/netfilter hooks
Blocks telemetry at the firewall level
"""

import platform
import subprocess
import socket
import struct
from pathlib import Path

class FirewallIntegration:
    """Integrate with system firewall for blocking"""
    
    def __init__(self):
        self.platform = platform.system()
        self.blocked_ips = set()
        self.blocked_domains = set()
        self.rules_installed = False
        
    def install_blocking_rules(self, domains, ips=None):
        """Install firewall rules to block domains/IPs"""
        if self.platform == "Linux":
            return self._install_linux_rules(domains, ips)
        elif self.platform == "Windows":
            return self._install_windows_rules(domains, ips)
        return False
    
    def _install_linux_rules(self, domains, ips=None):
        """Install Linux firewall rules using nftables or iptables"""
        # Try nftables first
        if self._has_nftables():
            return self._install_nftables_rules(domains, ips)
        # Fallback to iptables
        elif self._has_iptables():
            return self._install_iptables_rules(domains, ips)
        return False
    
    def _has_nftables(self):
        """Check if nftables is available"""
        try:
            result = subprocess.run(
                ['which', 'nft'],
                capture_output=True
            )
            return result.returncode == 0
        except:
            return False
    
    def _has_iptables(self):
        """Check if iptables is available"""
        try:
            result = subprocess.run(
                ['which', 'iptables'],
                capture_output=True
            )
            return result.returncode == 0
        except:
            return False
    
    def _install_nftables_rules(self, domains, ips=None):
        """Install blocking rules using nftables"""
        try:
            # Create table if not exists
            subprocess.run([
                'sudo', 'nft', 'add', 'table', 'inet', 'privacy_filter'
            ], stderr=subprocess.DEVNULL)
            
            # Create set for blocked IPs
            subprocess.run([
                'sudo', 'nft', 'add', 'set', 'inet', 'privacy_filter', 
                'blocked_ips', '{ type ipv4_addr; }'
            ], stderr=subprocess.DEVNULL)
            
            # Create output chain
            subprocess.run([
                'sudo', 'nft', 'add', 'chain', 'inet', 'privacy_filter',
                'output', '{ type filter hook output priority 0; }'
            ], stderr=subprocess.DEVNULL)
            
            # Add blocking rule
            subprocess.run([
                'sudo', 'nft', 'add', 'rule', 'inet', 'privacy_filter',
                'output', 'ip', 'daddr', '@blocked_ips', 'counter', 'drop'
            ], stderr=subprocess.DEVNULL)
            
            # Resolve domains to IPs and add to set
            if ips:
                for ip in list(ips)[:100]:  # Limit to avoid overwhelming
                    try:
                        subprocess.run([
                            'sudo', 'nft', 'add', 'element', 'inet',
                            'privacy_filter', 'blocked_ips', '{', ip, '}'
                        ], stderr=subprocess.DEVNULL)
                        self.blocked_ips.add(ip)
                    except:
                        pass
            
            self.rules_installed = True
            print("✓ nftables rules installed")
            return True
            
        except Exception as e:
            print(f"Error installing nftables rules: {e}")
            return False
    
    def _install_iptables_rules(self, domains, ips=None):
        """Install blocking rules using iptables"""
        try:
            # Create chain if not exists
            subprocess.run([
                'sudo', 'iptables', '-N', 'PRIVACY_FILTER'
            ], stderr=subprocess.DEVNULL)
            
            # Clear existing rules
            subprocess.run([
                'sudo', 'iptables', '-F', 'PRIVACY_FILTER'
            ], stderr=subprocess.DEVNULL)
            
            # Add to OUTPUT chain if not already there
            subprocess.run([
                'sudo', 'iptables', '-C', 'OUTPUT', '-j', 'PRIVACY_FILTER'
            ], stderr=subprocess.DEVNULL)
            
            if subprocess.run(['sudo', 'iptables', '-C', 'OUTPUT', '-j', 'PRIVACY_FILTER'],
                            stderr=subprocess.DEVNULL).returncode != 0:
                subprocess.run([
                    'sudo', 'iptables', '-A', 'OUTPUT', '-j', 'PRIVACY_FILTER'
                ], stderr=subprocess.DEVNULL)
            
            # Add blocking rules for IPs
            if ips:
                for ip in list(ips)[:100]:
                    try:
                        subprocess.run([
                            'sudo', 'iptables', '-A', 'PRIVACY_FILTER',
                            '-d', ip, '-j', 'DROP'
                        ], stderr=subprocess.DEVNULL)
                        self.blocked_ips.add(ip)
                    except:
                        pass
            
            self.rules_installed = True
            print("✓ iptables rules installed")
            return True
            
        except Exception as e:
            print(f"Error installing iptables rules: {e}")
            return False
    
    def _install_windows_rules(self, domains, ips=None):
        """Install Windows Filtering Platform rules"""
        try:
            import ctypes
            import ctypes.wintypes
            
            # Use PowerShell for firewall rules
            if ips:
                for ip in list(ips)[:100]:
                    try:
                        rule_name = f"PrivacyProtection_Block_{ip.replace('.', '_')}"
                        
                        # Check if rule exists
                        check_cmd = f'Get-NetFirewallRule -DisplayName "{rule_name}" -ErrorAction SilentlyContinue'
                        result = subprocess.run(
                            ['powershell', '-Command', check_cmd],
                            capture_output=True,
                            text=True
                        )
                        
                        if not result.stdout.strip():
                            # Create new rule
                            create_cmd = f'''
                            New-NetFirewallRule -DisplayName "{rule_name}" `
                                -Direction Outbound `
                                -Action Block `
                                -RemoteAddress {ip} `
                                -Protocol Any
                            '''
                            subprocess.run(
                                ['powershell', '-Command', create_cmd],
                                capture_output=True
                            )
                            self.blocked_ips.add(ip)
                    except:
                        pass
            
            self.rules_installed = True
            print("✓ Windows Firewall rules installed")
            return True
            
        except Exception as e:
            print(f"Error installing Windows firewall rules: {e}")
            return False
    
    def remove_blocking_rules(self):
        """Remove all installed firewall rules"""
        if self.platform == "Linux":
            self._remove_linux_rules()
        elif self.platform == "Windows":
            self._remove_windows_rules()
    
    def _remove_linux_rules(self):
        """Remove Linux firewall rules"""
        try:
            if self._has_nftables():
                subprocess.run([
                    'sudo', 'nft', 'delete', 'table', 'inet', 'privacy_filter'
                ], stderr=subprocess.DEVNULL)
            
            if self._has_iptables():
                subprocess.run([
                    'sudo', 'iptables', '-D', 'OUTPUT', '-j', 'PRIVACY_FILTER'
                ], stderr=subprocess.DEVNULL)
                subprocess.run([
                    'sudo', 'iptables', '-F', 'PRIVACY_FILTER'
                ], stderr=subprocess.DEVNULL)
                subprocess.run([
                    'sudo', 'iptables', '-X', 'PRIVACY_FILTER'
                ], stderr=subprocess.DEVNULL)
            
            print("✓ Linux firewall rules removed")
        except Exception as e:
            print(f"Error removing Linux firewall rules: {e}")
    
    def _remove_windows_rules(self):
        """Remove Windows firewall rules"""
        try:
            cmd = 'Get-NetFirewallRule -DisplayName "PrivacyProtection_Block*" | Remove-NetFirewallRule'
            subprocess.run(
                ['powershell', '-Command', cmd],
                capture_output=True,
                timeout=3  # Add timeout to prevent hanging
            )
            print("✓ Windows firewall rules removed")
        except subprocess.TimeoutExpired:
            print("⚠️ Firewall cleanup timed out (rules may remain)")
        except Exception as e:
            print(f"⚠️ Firewall cleanup: {e}")
    
    def add_blocked_ip(self, ip):
        """Add IP to block list"""
        if ip in self.blocked_ips:
            return
        
        if self.platform == "Linux":
            if self._has_nftables():
                try:
                    subprocess.run([
                        'sudo', 'nft', 'add', 'element', 'inet',
                        'privacy_filter', 'blocked_ips', '{', ip, '}'
                    ], stderr=subprocess.DEVNULL)
                    self.blocked_ips.add(ip)
                except:
                    pass
            elif self._has_iptables():
                try:
                    subprocess.run([
                        'sudo', 'iptables', '-A', 'PRIVACY_FILTER',
                        '-d', ip, '-j', 'DROP'
                    ], stderr=subprocess.DEVNULL)
                    self.blocked_ips.add(ip)
                except:
                    pass
        
        elif self.platform == "Windows":
            try:
                rule_name = f"PrivacyProtection_Block_{ip.replace('.', '_')}"
                create_cmd = f'''
                New-NetFirewallRule -DisplayName "{rule_name}" `
                    -Direction Outbound `
                    -Action Block `
                    -RemoteAddress {ip} `
                    -Protocol Any
                '''
                subprocess.run(
                    ['powershell', '-Command', create_cmd],
                    capture_output=True
                )
                self.blocked_ips.add(ip)
            except:
                pass
    
    def get_blocked_count(self):
        """Get count of blocked IPs"""
        return len(self.blocked_ips)
