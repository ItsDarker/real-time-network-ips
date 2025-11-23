"""
Interface Manager - Network Interface Detection and Management
"""

import psutil
import socket
from scapy.all import get_if_list, get_if_addr


class InterfaceManager:
    """Manages network interface detection and information"""

    def __init__(self):
        self.interfaces = []

    def get_interfaces(self):
        """
        Get list of available network interfaces with details

        Returns:
            list: List of interface dictionaries
        """
        self.interfaces = []

        try:
            # Get all network interfaces from psutil
            iface_names = list(psutil.net_if_addrs().keys())

            for iface_name in iface_names:
                iface_info = self._get_interface_info(iface_name)
                if iface_info:
                    self.interfaces.append(iface_info)

        except Exception as e:
            print(f"Error getting interfaces: {e}")

        return self.interfaces

    def _get_interface_info(self, iface_name):
        """
        Get detailed information about a specific interface

        Args:
            iface_name (str): Interface name

        Returns:
            dict: Interface information
        """
        try:
            iface_info = {
                'name': iface_name,
                'ip': None,
                'mac': None,
                'netmask': None,
                'description': None,
                'is_up': False
            }

            # Get additional info from psutil
            all_addrs = psutil.net_if_addrs()
            if iface_name in all_addrs:
                addrs = all_addrs[iface_name]
                for addr in addrs:
                    if addr.family == psutil.AF_LINK:
                        iface_info['mac'] = addr.address
                    if addr.family == socket.AF_INET:
                        iface_info['ip'] = addr.address
                        iface_info['netmask'] = addr.netmask

            # Get interface status from psutil
            net_if_stats = psutil.net_if_stats()
            if iface_name in net_if_stats:
                stats = net_if_stats[iface_name]
                iface_info['is_up'] = stats.isup

                # Add description for common interfaces
                if 'lo' in iface_name.lower():
                    iface_info['description'] = 'Loopback'
                elif 'eth' in iface_name.lower():
                    iface_info['description'] = 'Ethernet'
                elif 'wlan' in iface_name.lower() or 'wi-fi' in iface_name.lower():
                    iface_info['description'] = 'Wireless'
                elif 'docker' in iface_name.lower():
                    iface_info['description'] = 'Docker Virtual'
                elif 'veth' in iface_name.lower():
                    iface_info['description'] = 'Virtual Ethernet'

            return iface_info

        except Exception as e:
            print(f"Error getting info for interface {iface_name}: {e}")
            return None

    def get_interface_by_name(self, name):
        """
        Get interface information by name

        Args:
            name (str): Interface name

        Returns:
            dict: Interface information or None
        """
        if not self.interfaces:
            self.get_interfaces()

        for iface in self.interfaces:
            if iface['name'] == name:
                return iface

        return None
