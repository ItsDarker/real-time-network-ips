"""
Threat Blocker - Manages blocking of malicious IP addresses using system firewall
Cross-platform support for Windows (netsh) and Linux (iptables/nftables)
"""

import subprocess
import platform

class ThreatBlocker:
    """Manages blocking of malicious IP addresses"""

    def __init__(self):
        self.rule_prefix = "PacketAnalyser_Block_"
        self.platform = platform.system()
        self.blocked_ips = set()

    def block_ip(self, ip_address):
        """
        Block an IP address using system firewall.

        Args:
            ip_address (str): The IP address to block.

        Returns:
            bool: True if the command was successful, False otherwise.
        """
        if self.is_ip_blocked(ip_address):
            return True

        if self.platform == "Windows":
            return self._block_ip_windows(ip_address)
        elif self.platform == "Linux":
            return self._block_ip_linux(ip_address)
        else:
            print(f"Platform {self.platform} not supported for IP blocking")
            return False

    def _block_ip_windows(self, ip_address):
        """Block IP on Windows using netsh"""
        rule_name_in = f"{self.rule_prefix}{ip_address}_IN"
        rule_name_out = f"{self.rule_prefix}{ip_address}_OUT"
        try:
            # Block incoming traffic from this IP
            command_in = [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name_in}", "dir=in", "action=block", f"remoteip={ip_address}"
            ]
            result_in = subprocess.run(command_in, capture_output=True, text=True, check=True)
            
            # Block outgoing traffic to this IP
            command_out = [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name_out}", "dir=out", "action=block", f"remoteip={ip_address}"
            ]
            result_out = subprocess.run(command_out, capture_output=True, text=True, check=True)
            
            if result_in.returncode == 0 and result_out.returncode == 0:
                print(f"Successfully blocked {ip_address} (incoming and outgoing)")
                self.blocked_ips.add(ip_address)
                return True
            else:
                print(f"Error blocking {ip_address}: IN={result_in.stderr}, OUT={result_out.stderr}")
                return False
        except (subprocess.CalledProcessError, FileNotFoundError) as e:
            print(f"Failed to execute netsh command: {e}")
            return False

    def _block_ip_linux(self, ip_address):
        """Block IP on Linux using iptables"""
        try:
            # First try to create the chain if it doesn't exist
            subprocess.run(
                ["sudo", "iptables", "-N", self.rule_prefix],
                capture_output=True,
                stderr=subprocess.DEVNULL
            )

            # Link to OUTPUT chain if not already linked
            check_result = subprocess.run(
                ["sudo", "iptables", "-C", "OUTPUT", "-j", self.rule_prefix],
                capture_output=True,
                stderr=subprocess.DEVNULL
            )
            if check_result.returncode != 0:
                subprocess.run(
                    ["sudo", "iptables", "-A", "OUTPUT", "-j", self.rule_prefix],
                    capture_output=True,
                    check=True
                )

            # Link to INPUT chain if not already linked
            check_result_input = subprocess.run(
                ["sudo", "iptables", "-C", "INPUT", "-j", self.rule_prefix],
                capture_output=True,
                stderr=subprocess.DEVNULL
            )
            if check_result_input.returncode != 0:
                subprocess.run(
                    ["sudo", "iptables", "-A", "INPUT", "-j", self.rule_prefix],
                    capture_output=True,
                    check=True
                )

            # Add blocking rule for outgoing traffic (destination)
            result_out = subprocess.run(
                ["sudo", "iptables", "-A", self.rule_prefix, "-d", ip_address, "-j", "DROP"],
                capture_output=True,
                text=True,
                check=True
            )
            
            # Add blocking rule for incoming traffic (source)
            result_in = subprocess.run(
                ["sudo", "iptables", "-A", self.rule_prefix, "-s", ip_address, "-j", "DROP"],
                capture_output=True,
                text=True,
                check=True
            )
            
            if result_out.returncode == 0 and result_in.returncode == 0:
                print(f"Successfully blocked {ip_address} (incoming and outgoing)")
                self.blocked_ips.add(ip_address)
                return True
            else:
                print(f"Error blocking {ip_address}: OUT={result_out.stderr}, IN={result_in.stderr}")
                return False
        except (subprocess.CalledProcessError, FileNotFoundError) as e:
            print(f"Failed to execute iptables command: {e}")
            print("Note: IP blocking requires sudo privileges on Linux")
            return False

    def unblock_ip(self, ip_address):
        """
        Unblock an IP address by deleting the corresponding firewall rule.

        Args:
            ip_address (str): The IP address to unblock.

        Returns:
            bool: True if the command was successful, False otherwise.
        """
        if not self.is_ip_blocked(ip_address):
            return True

        if self.platform == "Windows":
            return self._unblock_ip_windows(ip_address)
        elif self.platform == "Linux":
            return self._unblock_ip_linux(ip_address)
        else:
            return False

    def _unblock_ip_windows(self, ip_address):
        """Unblock IP on Windows"""
        rule_name_in = f"{self.rule_prefix}{ip_address}_IN"
        rule_name_out = f"{self.rule_prefix}{ip_address}_OUT"
        try:
            # Delete incoming rule
            command_in = [
                "netsh", "advfirewall", "firewall", "delete", "rule",
                f"name={rule_name_in}"
            ]
            result_in = subprocess.run(command_in, capture_output=True, text=True)
            
            # Delete outgoing rule
            command_out = [
                "netsh", "advfirewall", "firewall", "delete", "rule",
                f"name={rule_name_out}"
            ]
            result_out = subprocess.run(command_out, capture_output=True, text=True)
            
            print(f"Successfully unblocked {ip_address}")
            self.blocked_ips.discard(ip_address)
            return True
        except (subprocess.CalledProcessError, FileNotFoundError) as e:
            print(f"Failed to execute netsh command: {e}")
            return False

    def _unblock_ip_linux(self, ip_address):
        """Unblock IP on Linux"""
        try:
            # Remove outgoing rule
            result_out = subprocess.run(
                ["sudo", "iptables", "-D", self.rule_prefix, "-d", ip_address, "-j", "DROP"],
                capture_output=True,
                text=True
            )
            
            # Remove incoming rule
            result_in = subprocess.run(
                ["sudo", "iptables", "-D", self.rule_prefix, "-s", ip_address, "-j", "DROP"],
                capture_output=True,
                text=True
            )
            
            print(f"Successfully unblocked {ip_address}")
            self.blocked_ips.discard(ip_address)
            return True
        except (subprocess.CalledProcessError, FileNotFoundError) as e:
            print(f"Failed to execute iptables command: {e}")
            return False

    def is_ip_blocked(self, ip_address):
        """
        Check if an IP address is currently blocked by a rule created by this class.

        Args:
            ip_address (str): The IP address to check.

        Returns:
            bool: True if a blocking rule exists, False otherwise.
        """
        # Check in-memory cache first
        if ip_address in self.blocked_ips:
            return True

        if self.platform == "Windows":
            return self._is_ip_blocked_windows(ip_address)
        elif self.platform == "Linux":
            return self._is_ip_blocked_linux(ip_address)
        else:
            return False

    def _is_ip_blocked_windows(self, ip_address):
        """Check if IP is blocked on Windows"""
        rule_name_in = f"{self.rule_prefix}{ip_address}_IN"
        try:
            command = [
                "netsh", "advfirewall", "firewall", "show", "rule",
                f"name={rule_name_in}"
            ]
            result = subprocess.run(command, capture_output=True, text=True)
            return "No rules match the specified criteria." not in result.stdout
        except (subprocess.CalledProcessError, FileNotFoundError) as e:
            print(f"Failed to execute netsh command: {e}")
            return False

    def _is_ip_blocked_linux(self, ip_address):
        """Check if IP is blocked on Linux"""
        try:
            # Check if either rule exists (incoming or outgoing)
            result_out = subprocess.run(
                ["sudo", "iptables", "-C", self.rule_prefix, "-d", ip_address, "-j", "DROP"],
                capture_output=True,
                stderr=subprocess.DEVNULL
            )
            result_in = subprocess.run(
                ["sudo", "iptables", "-C", self.rule_prefix, "-s", ip_address, "-j", "DROP"],
                capture_output=True,
                stderr=subprocess.DEVNULL
            )
            return result_out.returncode == 0 or result_in.returncode == 0
        except (subprocess.CalledProcessError, FileNotFoundError):
            return False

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
        else:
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

            self.blocked_ips.clear()
            print(f"✅ Removed {len(rules_to_delete)} firewall rules")
            return True
        except Exception as e:
            print(f"❌ Error removing firewall rules: {e}")
            return False

    def _unblock_all_linux(self):
        """Unblock all IPs on Linux by flushing and removing our custom chain"""
        try:
            # Flush all rules in our chain
            subprocess.run(
                ["sudo", "iptables", "-F", self.rule_prefix],
                capture_output=True,
                stderr=subprocess.DEVNULL
            )

            # Remove chain references from INPUT and OUTPUT
            subprocess.run(
                ["sudo", "iptables", "-D", "INPUT", "-j", self.rule_prefix],
                capture_output=True,
                stderr=subprocess.DEVNULL
            )
            subprocess.run(
                ["sudo", "iptables", "-D", "OUTPUT", "-j", self.rule_prefix],
                capture_output=True,
                stderr=subprocess.DEVNULL
            )

            # Delete the chain
            subprocess.run(
                ["sudo", "iptables", "-X", self.rule_prefix],
                capture_output=True,
                stderr=subprocess.DEVNULL
            )

            self.blocked_ips.clear()
            print(f"✅ Removed all firewall rules from chain {self.rule_prefix}")
            return True
        except Exception as e:
            print(f"❌ Error removing firewall rules: {e}")
            return False

    def get_blocked_ips(self):
        """
        Get list of currently blocked IPs.

        Returns:
            list: List of blocked IP addresses.
        """
        return list(self.blocked_ips)
