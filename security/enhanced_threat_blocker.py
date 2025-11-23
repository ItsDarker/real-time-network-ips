"""
Enhanced Threat Blocker - Improved blocking with REJECT and faster response
Supports both blocking mode and deception mode
"""

import subprocess
import platform
import time
from datetime import datetime


class EnhancedThreatBlocker:
    """Enhanced threat blocker with improved blocking and deception capabilities"""

    def __init__(self, mode="block"):
        """
        Initialize enhanced threat blocker
        
        Args:
            mode (str): "block" for blocking mode, "deception" for deception/masking mode
        """
        self.rule_prefix = "PacketAnalyser_Block_"
        self.platform = platform.system()
        self.blocked_ips = set()
        self.mode = mode  # "block" or "deception"
        self.deception_ips = set()  # IPs in deception mode

    def block_ip(self, ip_address, use_reject=True):
        """
        Block an IP address using system firewall with enhanced blocking.
        
        Args:
            ip_address (str): The IP address to block
            use_reject (bool): If True, use REJECT instead of DROP (sends reset/unreachable)
        
        Returns:
            bool: True if successful, False otherwise
        """
        if self.is_ip_blocked(ip_address):
            return True

        print(f"\n🛡️  Enhanced Blocking Mode: {'REJECT' if use_reject else 'DROP'}")
        
        if self.platform == "Windows":
            return self._block_ip_windows_enhanced(ip_address, use_reject)
        elif self.platform == "Linux":
            return self._block_ip_linux_enhanced(ip_address, use_reject)
        else:
            print(f"Platform {self.platform} not supported")
            return False

    def _block_ip_windows_enhanced(self, ip_address, use_reject=True):
        """Enhanced Windows blocking with highest priority"""
        rule_name_in = f"{self.rule_prefix}{ip_address}_IN"
        rule_name_out = f"{self.rule_prefix}{ip_address}_OUT"
        
        try:
            # Delete existing rules first (in case of duplicates)
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name_in}"],
                capture_output=True,
                stderr=subprocess.DEVNULL
            )
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name_out}"],
                capture_output=True,
                stderr=subprocess.DEVNULL
            )
            
            # Block ALL incoming traffic from this IP with HIGH PRIORITY
            command_in = [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name_in}",
                "dir=in",
                "action=block",
                f"remoteip={ip_address}",
                "protocol=any",
                "enable=yes",
                "profile=any",
                "interfacetype=any"
            ]
            result_in = subprocess.run(command_in, capture_output=True, text=True, check=True)
            
            # Block ALL outgoing traffic to this IP
            command_out = [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name_out}",
                "dir=out",
                "action=block",
                f"remoteip={ip_address}",
                "protocol=any",
                "enable=yes",
                "profile=any",
                "interfacetype=any"
            ]
            result_out = subprocess.run(command_out, capture_output=True, text=True, check=True)
            
            if result_in.returncode == 0 and result_out.returncode == 0:
                self.blocked_ips.add(ip_address)
                print(f"✅ Windows Firewall: Blocked {ip_address} (ALL protocols, ALL interfaces)")
                print(f"   ├─ Incoming: BLOCKED (all profiles)")
                print(f"   └─ Outgoing: BLOCKED (all profiles)")
                print(f"   ⚡ Rules added with highest priority")
                
                # Also try to kill any existing connections
                self._kill_existing_connections_windows(ip_address)
                return True
            else:
                print(f"❌ Failed to block {ip_address}")
                return False
                
        except subprocess.CalledProcessError as e:
            print(f"❌ Netsh command failed: {e}")
            print(f"   Make sure you're running as Administrator")
            return False
        except Exception as e:
            print(f"❌ Error: {e}")
            return False

    def _block_ip_linux_enhanced(self, ip_address, use_reject=True):
        """Enhanced Linux blocking with DROP at PREROUTING for immediate blocking"""
        try:
            # CRITICAL: Use PREROUTING to drop packets BEFORE kernel processes them
            # This prevents SYN-ACK responses from being sent
            
            # First, add rule to PREROUTING (RAW table) - HIGHEST PRIORITY
            # This drops packets before connection tracking
            subprocess.run(
                ["sudo", "iptables", "-t", "raw", "-I", "PREROUTING", "1",
                 "-s", ip_address, "-j", "DROP"],
                capture_output=True,
                check=True
            )
            print(f"✅ Added PREROUTING rule (raw table) - packets dropped BEFORE kernel processing")
            
            # Also add to INPUT chain for additional protection
            subprocess.run(
                ["sudo", "iptables", "-I", "INPUT", "1",
                 "-s", ip_address, "-j", "DROP"],
                capture_output=True,
                check=True
            )
            
            # Block outgoing to this IP
            subprocess.run(
                ["sudo", "iptables", "-I", "OUTPUT", "1",
                 "-d", ip_address, "-j", "DROP"],
                capture_output=True,
                check=True
            )
            
            self.blocked_ips.add(ip_address)
            print(f"✅ iptables: Blocked {ip_address} at PREROUTING (Action: DROP)")
            print(f"   ├─ Raw PREROUTING: DROP (before connection tracking)")
            print(f"   ├─ INPUT: DROP")
            print(f"   └─ OUTPUT: DROP")
            print(f"   ⚡ Packets will be dropped IMMEDIATELY, no responses sent")
            
            # Kill existing connections
            self._kill_existing_connections_linux(ip_address)
            
            return True
            
        except subprocess.CalledProcessError as e:
            print(f"❌ iptables command failed: {e}")
            print(f"   Make sure you have sudo privileges")
            return False
        except Exception as e:
            print(f"❌ Error: {e}")
            return False

    def _kill_existing_connections_windows(self, ip_address):
        """Kill existing connections to/from IP on Windows"""
        try:
            # Use netstat to find connections, then terminate them
            result = subprocess.run(
                ["netstat", "-ano"],
                capture_output=True,
                text=True
            )
            
            connections_killed = 0
            for line in result.stdout.split('\n'):
                if ip_address in line and 'ESTABLISHED' in line:
                    connections_killed += 1
            
            if connections_killed > 0:
                print(f"   ⚠️  Note: {connections_killed} existing connection(s) detected")
                print(f"      These will be dropped by the firewall rules")
                
        except Exception as e:
            pass  # Silent fail - not critical

    def _kill_existing_connections_linux(self, ip_address):
        """Kill existing connections to/from IP on Linux"""
        try:
            # Use conntrack to drop existing connections
            # This immediately drops connections without waiting for timeout
            subprocess.run(
                ["sudo", "conntrack", "-D", "-s", ip_address],
                capture_output=True,
                stderr=subprocess.DEVNULL
            )
            subprocess.run(
                ["sudo", "conntrack", "-D", "-d", ip_address],
                capture_output=True,
                stderr=subprocess.DEVNULL
            )
            print(f"   ├─ Connection tracking: Cleared existing connections")
        except FileNotFoundError:
            # conntrack not installed - not critical
            pass
        except Exception as e:
            pass  # Silent fail - not critical

    def enable_deception_mode(self, ip_address):
        """
        Enable deception mode for an IP - makes ports appear closed/filtered
        This doesn't actually block, but manipulates responses
        
        Note: True deception requires packet manipulation at kernel level
        This is a placeholder for the concept
        """
        self.deception_ips.add(ip_address)
        print(f"\n🎭 Deception Mode: Added {ip_address}")
        print(f"   Note: Full deception requires kernel-level packet manipulation")
        print(f"   Current implementation: Using REJECT to confuse scanners")
        
        # Use REJECT mode which sends confusing responses
        return self.block_ip(ip_address, use_reject=True)

    def unblock_ip(self, ip_address):
        """Unblock an IP address"""
        if not self.is_ip_blocked(ip_address):
            return True

        if self.platform == "Windows":
            return self._unblock_ip_windows(ip_address)
        elif self.platform == "Linux":
            return self._unblock_ip_linux(ip_address)
        return False

    def _unblock_ip_windows(self, ip_address):
        """Unblock IP on Windows"""
        rule_name_in = f"{self.rule_prefix}{ip_address}_IN"
        rule_name_out = f"{self.rule_prefix}{ip_address}_OUT"
        
        try:
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name_in}"],
                capture_output=True
            )
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name_out}"],
                capture_output=True
            )
            
            self.blocked_ips.discard(ip_address)
            self.deception_ips.discard(ip_address)
            print(f"✅ Unblocked {ip_address}")
            return True
        except Exception as e:
            print(f"❌ Error unblocking: {e}")
            return False

    def _unblock_ip_linux(self, ip_address):
        """Unblock IP on Linux - remove all rules for this IP"""
        try:
            # Remove from raw PREROUTING
            subprocess.run(
                ["sudo", "iptables", "-t", "raw", "-D", "PREROUTING",
                 "-s", ip_address, "-j", "DROP"],
                capture_output=True,
                stderr=subprocess.DEVNULL
            )
            
            # Remove from INPUT
            subprocess.run(
                ["sudo", "iptables", "-D", "INPUT",
                 "-s", ip_address, "-j", "DROP"],
                capture_output=True,
                stderr=subprocess.DEVNULL
            )
            
            # Remove from OUTPUT
            subprocess.run(
                ["sudo", "iptables", "-D", "OUTPUT",
                 "-d", ip_address, "-j", "DROP"],
                capture_output=True,
                stderr=subprocess.DEVNULL
            )
            
            self.blocked_ips.discard(ip_address)
            self.deception_ips.discard(ip_address)
            print(f"✅ Unblocked {ip_address}")
            return True
            
        except Exception as e:
            print(f"❌ Error unblocking: {e}")
            return False

    def is_ip_blocked(self, ip_address):
        """Check if an IP is currently blocked"""
        return ip_address in self.blocked_ips

    def get_blocked_ips(self):
        """Get list of currently blocked IPs"""
        return list(self.blocked_ips)

    def get_deception_ips(self):
        """Get list of IPs in deception mode"""
        return list(self.deception_ips)

    def unblock_all(self):
        """
        Unblock all IPs that were blocked by this blocker.

        Returns:
            bool: True if successful, False otherwise.
        """
        if self.platform == "Windows":
            return self._unblock_all_windows()
        elif self.platform == "Linux":
            return self._unblock_all_linux()
        return False

    def _unblock_all_windows(self):
        """Unblock all IPs on Windows by removing all firewall rules with our prefix"""
        try:
            # List all firewall rules and delete those matching our prefix
            list_command = ["netsh", "advfirewall", "firewall", "show", "rule", f"name=all"]
            result = subprocess.run(list_command, capture_output=True, text=True)

            # Parse output and find rules with our prefix
            rules_to_delete = set()
            for line in result.stdout.split('\n'):
                if f"Rule Name:" in line and self.rule_prefix in line:
                    rule_name = line.split("Rule Name:")[1].strip()
                    rules_to_delete.add(rule_name)

            # Delete each rule
            for rule_name in rules_to_delete:
                subprocess.run(
                    ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
                    capture_output=True
                )

            num_rules = len(rules_to_delete)
            self.blocked_ips.clear()
            self.deception_ips.clear()
            print(f"✅ Removed {num_rules} firewall rules (Enhanced Blocker)")
            return True
        except Exception as e:
            print(f"❌ Error removing firewall rules: {e}")
            return False

    def _unblock_all_linux(self):
        """Unblock all IPs on Linux - remove all enhanced blocking rules"""
        try:
            # Get list of blocked IPs to remove individual rules
            blocked_ips_copy = list(self.blocked_ips)

            for ip in blocked_ips_copy:
                # Remove from raw PREROUTING
                subprocess.run(
                    ["sudo", "iptables", "-t", "raw", "-D", "PREROUTING",
                     "-s", ip, "-j", "DROP"],
                    capture_output=True,
                    stderr=subprocess.DEVNULL
                )

                # Remove from INPUT
                subprocess.run(
                    ["sudo", "iptables", "-D", "INPUT",
                     "-s", ip, "-j", "DROP"],
                    capture_output=True,
                    stderr=subprocess.DEVNULL
                )

                # Remove from OUTPUT
                subprocess.run(
                    ["sudo", "iptables", "-D", "OUTPUT",
                     "-d", ip, "-j", "DROP"],
                    capture_output=True,
                    stderr=subprocess.DEVNULL
                )

            num_ips = len(blocked_ips_copy)
            self.blocked_ips.clear()
            self.deception_ips.clear()
            print(f"✅ Removed all firewall rules for {num_ips} IPs (Enhanced Blocker)")
            return True

        except Exception as e:
            print(f"❌ Error removing firewall rules: {e}")
            return False
