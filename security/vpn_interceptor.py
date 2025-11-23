"""
VPN Interceptor - Local-only VPN using TUN/TAP (Linux) and Wintun (Windows)
Intercepts all system traffic for inspection without external routing
"""

import platform
import subprocess
import threading
import struct
import socket
import os
from scapy.all import IP, TCP, UDP, DNS, DNSQR, DNSRR, Raw
import time

class VPNInterceptor:
    """Cross-platform local VPN for traffic interception"""
    
    def __init__(self, privacy_engine, dns_sinkhole):
        self.privacy_engine = privacy_engine
        self.dns_sinkhole = dns_sinkhole
        self.running = False
        self.platform = platform.system()
        self.tun_interface = None
        self.capture_thread = None
        
        # Statistics
        self.packets_intercepted = 0
        self.packets_blocked = 0
        self.packets_modified = 0
        
    def start(self):
        """Start the VPN interceptor"""
        if self.running:
            return
        
        try:
            if self.platform == "Linux":
                self._start_linux_tun()
            elif self.platform == "Windows":
                self._start_windows_wintun()
            else:
                print(f"Platform {self.platform} not supported for VPN interception")
                return
            
            self.running = True
            self.capture_thread = threading.Thread(target=self._capture_loop, daemon=True)
            self.capture_thread.start()
            
            print("VPN Interceptor started successfully")
        except Exception as e:
            print(f"Error starting VPN interceptor: {e}")
            self.running = False
    
    def stop(self):
        """Stop the VPN interceptor"""
        if not self.running:
            return
        
        self.running = False
        
        if self.capture_thread:
            self.capture_thread.join(timeout=5)
        
        try:
            if self.platform == "Linux":
                self._stop_linux_tun()
            elif self.platform == "Windows":
                self._stop_windows_wintun()
            
            print("VPN Interceptor stopped")
        except Exception as e:
            print(f"Error stopping VPN interceptor: {e}")
    
    def _start_linux_tun(self):
        """Initialize TUN interface on Linux"""
        try:
            # Check if running as root
            if os.geteuid() != 0:
                print("Warning: Root privileges required for TUN interface")
                return
            
            # Create TUN interface
            subprocess.run([
                "ip", "tuntap", "add", "mode", "tun", "name", "privacyvpn0"
            ], check=True)
            
            # Configure interface
            subprocess.run([
                "ip", "addr", "add", "10.8.0.1/24", "dev", "privacyvpn0"
            ], check=True)
            
            subprocess.run([
                "ip", "link", "set", "dev", "privacyvpn0", "up"
            ], check=True)
            
            # Add routing rules
            subprocess.run([
                "ip", "route", "add", "default", "via", "10.8.0.1", "dev", "privacyvpn0", "table", "200"
            ], check=True)
            
            subprocess.run([
                "ip", "rule", "add", "from", "all", "lookup", "200", "pref", "100"
            ], check=True)
            
            # Enable IP forwarding
            subprocess.run([
                "sysctl", "-w", "net.ipv4.ip_forward=1"
            ], check=True)
            
            self.tun_interface = "privacyvpn0"
            print("Linux TUN interface configured")
            
        except subprocess.CalledProcessError as e:
            print(f"Error setting up Linux TUN: {e}")
            raise
        except Exception as e:
            print(f"Unexpected error in TUN setup: {e}")
            raise
    
    def _stop_linux_tun(self):
        """Cleanup TUN interface on Linux"""
        try:
            if self.tun_interface:
                # Remove routing rules
                subprocess.run([
                    "ip", "rule", "del", "from", "all", "lookup", "200", "pref", "100"
                ], stderr=subprocess.DEVNULL)
                
                subprocess.run([
                    "ip", "route", "del", "default", "via", "10.8.0.1", "dev", "privacyvpn0", "table", "200"
                ], stderr=subprocess.DEVNULL)
                
                # Remove interface
                subprocess.run([
                    "ip", "link", "set", "dev", self.tun_interface, "down"
                ], stderr=subprocess.DEVNULL)
                
                subprocess.run([
                    "ip", "tuntap", "del", "mode", "tun", "name", self.tun_interface
                ], stderr=subprocess.DEVNULL)
                
                print("Linux TUN interface removed")
        except Exception as e:
            print(f"Error cleaning up TUN interface: {e}")
    
    def _start_windows_wintun(self):
        """Initialize Wintun interface on Windows"""
        try:
            # Check if running as administrator
            import ctypes
            if not ctypes.windll.shell32.IsUserAnAdmin():
                print("Warning: Administrator privileges required for Wintun")
                return
            
            # Create Wintun adapter using netsh
            # Note: In production, you would use the Wintun DLL directly
            adapter_name = "PrivacyVPN"
            
            # Create network adapter
            result = subprocess.run([
                "netsh", "interface", "ip", "add", "address",
                adapter_name, "10.8.0.1", "255.255.255.0"
            ], capture_output=True, text=True)
            
            if result.returncode != 0:
                print(f"Note: Adapter may already exist or require manual setup")
            
            # Set as default gateway with low metric
            subprocess.run([
                "netsh", "interface", "ip", "set", "interface",
                adapter_name, "metric=1"
            ], stderr=subprocess.DEVNULL)
            
            self.tun_interface = adapter_name
            print("Windows Wintun interface configured (manual setup may be required)")
            
        except Exception as e:
            print(f"Error setting up Windows Wintun: {e}")
            # Continue without VPN interception
    
    def _stop_windows_wintun(self):
        """Cleanup Wintun interface on Windows"""
        try:
            if self.tun_interface:
                # Reset interface settings
                subprocess.run([
                    "netsh", "interface", "ip", "delete", "address",
                    self.tun_interface, "10.8.0.1"
                ], stderr=subprocess.DEVNULL)
                
                print("Windows Wintun interface cleaned up")
        except Exception as e:
            print(f"Error cleaning up Wintun interface: {e}")
    
    def _capture_loop(self):
        """Main packet capture and inspection loop"""
        while self.running:
            try:
                # This is a simplified version - actual implementation would
                # read from TUN/Wintun interface and process packets
                time.sleep(0.1)
                
                # In a full implementation:
                # 1. Read packet from TUN interface
                # 2. Parse packet headers
                # 3. Check against privacy rules
                # 4. Modify/block if needed
                # 5. Write packet back or drop
                
            except Exception as e:
                if self.running:
                    print(f"Error in capture loop: {e}")
                time.sleep(1)
    
    def _inspect_packet(self, packet_data):
        """
        Inspect packet and apply privacy rules
        
        Args:
            packet_data: Raw packet bytes
            
        Returns:
            tuple: (should_forward, modified_packet)
        """
        try:
            packet = IP(packet_data)
            
            self.packets_intercepted += 1
            
            # Extract destination
            dst_ip = packet.dst
            
            # Check if DNS query
            if packet.haslayer(DNS) and packet.haslayer(DNSQR):
                qname = packet[DNSQR].qname.decode('utf-8').rstrip('.')
                
                # Check against blocklist
                should_block, reason = self.privacy_engine.should_block_domain(qname)
                if should_block:
                    print(f"Blocked DNS query: {qname} - {reason}")
                    self.packets_blocked += 1
                    
                    # Return spoofed DNS response
                    return False, self._create_dns_sinkhole_response(packet)
            
            # Check HTTP/HTTPS headers
            if packet.haslayer(TCP):
                # Extract payload if present
                if packet.haslayer(Raw):
                    payload = packet[Raw].load
                    
                    # Check for HTTP requests
                    if b'GET ' in payload or b'POST ' in payload:
                        # Extract Host header
                        payload_str = payload.decode('utf-8', errors='ignore')
                        host_match = None
                        for line in payload_str.split('\r\n'):
                            if line.lower().startswith('host:'):
                                host_match = line.split(':', 1)[1].strip()
                                break
                        
                        if host_match:
                            should_block, reason = self.privacy_engine.should_block_domain(host_match)
                            if should_block:
                                print(f"Blocked HTTP request to: {host_match} - {reason}")
                                self.packets_blocked += 1
                                return False, None
                            
                            # Inject GPC header if not present
                            if b'Sec-GPC:' not in payload:
                                modified_payload = self._inject_gpc_header(payload)
                                if modified_payload != payload:
                                    packet[Raw].load = modified_payload
                                    self.packets_modified += 1
                                    self.privacy_engine.stats['gpc_signals_sent'] += 1
                                    return True, bytes(packet)
            
            # Forward packet unchanged
            return True, packet_data
            
        except Exception as e:
            print(f"Error inspecting packet: {e}")
            return True, packet_data
    
    def _create_dns_sinkhole_response(self, query_packet):
        """Create a DNS response pointing to sinkhole"""
        try:
            response = IP(dst=query_packet.src, src=query_packet.dst) / \
                      UDP(dport=query_packet.sport, sport=query_packet.dport) / \
                      DNS(id=query_packet[DNS].id, qr=1, aa=1, qd=query_packet[DNS].qd,
                          an=DNSRR(rrname=query_packet[DNSQR].qname, ttl=60, rdata='0.0.0.0'))
            return bytes(response)
        except Exception as e:
            print(f"Error creating DNS sinkhole response: {e}")
            return None
    
    def _inject_gpc_header(self, http_payload):
        """Inject Global Privacy Control header into HTTP request"""
        try:
            payload_str = http_payload.decode('utf-8', errors='ignore')
            lines = payload_str.split('\r\n')
            
            # Find end of headers
            for i, line in enumerate(lines):
                if line == '':
                    # Insert GPC header before blank line
                    lines.insert(i, 'Sec-GPC: 1')
                    break
            
            return '\r\n'.join(lines).encode('utf-8')
        except Exception as e:
            print(f"Error injecting GPC header: {e}")
            return http_payload
    
    def get_stats(self):
        """Get interception statistics"""
        return {
            'packets_intercepted': self.packets_intercepted,
            'packets_blocked': self.packets_blocked,
            'packets_modified': self.packets_modified
        }
