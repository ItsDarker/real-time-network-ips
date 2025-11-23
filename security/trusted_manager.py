"""
Trusted Manager - Manages a list of trusted IP addresses
"""

import os

class TrustedManager:
    """Manages a list of trusted IP addresses"""

    def __init__(self, trusted_ips_file="trusted_ips.txt"):
        self.trusted_ips_file = trusted_ips_file
        self.trusted_ips = set()
        self.load_trusted_ips()

    def load_trusted_ips(self):
        """Load trusted IPs from a file"""
        if os.path.exists(self.trusted_ips_file):
            with open(self.trusted_ips_file, "r") as f:
                self.trusted_ips = set(line.strip() for line in f)

    def save_trusted_ips(self):
        """Save trusted IPs to a file"""
        with open(self.trusted_ips_file, "w") as f:
            for ip in self.trusted_ips:
                f.write(f"{ip}\n")

    def add_trusted_ip(self, ip_address):
        """
        Add an IP address to the trusted list.

        Args:
            ip_address (str): The IP address to trust.
        """
        if ip_address not in self.trusted_ips:
            self.trusted_ips.add(ip_address)
            self.save_trusted_ips()
            print(f"Added {ip_address} to trusted list.")

    def remove_trusted_ip(self, ip_address):
        """
        Remove an IP address from the trusted list.

        Args:
            ip_address (str): The IP address to untrust.
        """
        if ip_address in self.trusted_ips:
            self.trusted_ips.remove(ip_address)
            self.save_trusted_ips()
            print(f"Removed {ip_address} from trusted list.")

    def is_trusted(self, ip_address):
        """
        Check if an IP address is in the trusted list.

        Args:
            ip_address (str): The IP address to check.

        Returns:
            bool: True if the IP is trusted, False otherwise.
        """
        return ip_address in self.trusted_ips
