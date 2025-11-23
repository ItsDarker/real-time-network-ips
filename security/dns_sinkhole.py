"""
DNS Sinkhole - Local DNS proxy to redirect tracker domains to 0.0.0.0
Supports dnsmasq/unbound on Linux and local DNS proxy on Windows
"""

import platform
import subprocess
import threading
import socket
import struct
from scapy.all import DNS, DNSQR, DNSRR, IP, UDP
import os
import time

class DNSSinkhole:
    """DNS sinkhole to block tracker domains at DNS level"""
    
    def __init__(self, privacy_engine):
        self.privacy_engine = privacy_engine
        self.running = False
        self.platform = platform.system()
        self.dns_server_thread = None
        self.dns_socket = None
        self.sinkhole_ip = "0.0.0.0"
        
        # DNS server configuration
        self.listen_address = "127.0.0.1"
        self.listen_port = 5353  # Use alternate port to avoid conflicts
        self.upstream_dns = "8.8.8.8"  # Google DNS as fallback
        
        # Statistics
        self.queries_received = 0
        self.queries_blocked = 0
        self.queries_forwarded = 0
        
    def start(self):
        """Start DNS sinkhole"""
        if self.running:
            return
        
        try:
            if self.platform == "Linux":
                self._start_linux_dns()
            elif self.platform == "Windows":
                self._start_windows_dns()
            else:
                print(f"Platform {self.platform} not supported for DNS sinkhole")
                return
            
            self.running = True
            print(f"DNS Sinkhole started on {self.listen_address}:{self.listen_port}")
            
        except Exception as e:
            print(f"Error starting DNS sinkhole: {e}")
            self.running = False
    
    def stop(self):
        """Stop DNS sinkhole"""
        if not self.running:
            return
        
        self.running = False
        
        if self.dns_socket:
            try:
                self.dns_socket.close()
            except:
                pass
        
        if self.dns_server_thread:
            self.dns_server_thread.join(timeout=5)
        
        try:
            if self.platform == "Linux":
                self._stop_linux_dns()
            elif self.platform == "Windows":
                self._stop_windows_dns()
            
            print("DNS Sinkhole stopped")
        except Exception as e:
            print(f"Error stopping DNS sinkhole: {e}")
    
    def _start_linux_dns(self):
        """Start DNS sinkhole on Linux using local DNS server"""
        try:
            # Check if dnsmasq is installed
            dnsmasq_available = subprocess.run(
                ["which", "dnsmasq"], 
                capture_output=True
            ).returncode == 0
            
            if dnsmasq_available and os.geteuid() == 0:
                self._setup_dnsmasq()
            else:
                # Fallback to custom DNS server
                self._start_custom_dns_server()
            
        except Exception as e:
            print(f"Error starting Linux DNS: {e}")
            self._start_custom_dns_server()
    
    def _setup_dnsmasq(self):
        """Configure dnsmasq for tracker blocking"""
        try:
            config_file = "/etc/dnsmasq.d/privacy-protection.conf"
            
            # Generate dnsmasq configuration
            with open(config_file, 'w') as f:
                f.write("# Privacy Protection - Auto-generated\n")
                f.write(f"listen-address={self.listen_address}\n")
                f.write(f"port={self.listen_port}\n")
                
                # Add blocked domains
                for domain in list(self.privacy_engine.blocked_domains)[:1000]:  # Limit to avoid huge file
                    f.write(f"address=/{domain}/{self.sinkhole_ip}\n")
            
            # Restart dnsmasq
            subprocess.run(["systemctl", "restart", "dnsmasq"], check=True)
            print("dnsmasq configured for tracker blocking")
            
        except Exception as e:
            print(f"Error setting up dnsmasq: {e}")
            raise
    
    def _stop_linux_dns(self):
        """Stop Linux DNS configuration"""
        try:
            config_file = "/etc/dnsmasq.d/privacy-protection.conf"
            if os.path.exists(config_file):
                os.remove(config_file)
                subprocess.run(["systemctl", "restart", "dnsmasq"], stderr=subprocess.DEVNULL)
        except Exception as e:
            print(f"Error stopping Linux DNS: {e}")
    
    def _start_windows_dns(self):
        """Start DNS sinkhole on Windows using local DNS proxy"""
        try:
            # Start custom DNS server
            self._start_custom_dns_server()
            
            print("Windows DNS proxy started (consider configuring DNS to 127.0.0.1)")
            
        except Exception as e:
            print(f"Error starting Windows DNS: {e}")
    
    def _stop_windows_dns(self):
        """Stop Windows DNS configuration"""
        # Cleanup is handled by stop() method
        pass
    
    def _start_custom_dns_server(self):
        """Start custom DNS server implementation"""
        try:
            # Create UDP socket for DNS
            self.dns_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.dns_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.dns_socket.bind((self.listen_address, self.listen_port))
            self.dns_socket.settimeout(1.0)
            
            # Start DNS server thread
            self.dns_server_thread = threading.Thread(
                target=self._dns_server_loop,
                daemon=True
            )
            self.dns_server_thread.start()
            
            print(f"Custom DNS server started on {self.listen_address}:{self.listen_port}")
            
        except Exception as e:
            print(f"Error starting custom DNS server: {e}")
            raise
    
    def _dns_server_loop(self):
        """Main DNS server loop"""
        while self.running:
            try:
                # Receive DNS query
                data, addr = self.dns_socket.recvfrom(512)
                self.queries_received += 1
                
                # Process query in separate thread to avoid blocking
                threading.Thread(
                    target=self._handle_dns_query,
                    args=(data, addr),
                    daemon=True
                ).start()
                
            except socket.timeout:
                continue
            except Exception as e:
                if self.running:
                    print(f"Error in DNS server loop: {e}")
                time.sleep(0.1)
    
    def _handle_dns_query(self, data, addr):
        """Handle a single DNS query"""
        try:
            # Parse DNS query
            query = DNS(data)
            
            if query.haslayer(DNSQR):
                qname = query[DNSQR].qname.decode('utf-8').rstrip('.')
                qtype = query[DNSQR].qtype
                
                # Check if domain should be blocked
                should_block, reason = self.privacy_engine.should_block_domain(qname)
                
                if should_block:
                    # Send sinkhole response
                    response = self._create_sinkhole_response(query, qname)
                    self.queries_blocked += 1
                    print(f"DNS Sinkhole blocked: {qname} -> {self.sinkhole_ip}")
                else:
                    # Forward to upstream DNS
                    response = self._forward_dns_query(data)
                    self.queries_forwarded += 1
                
                if response:
                    self.dns_socket.sendto(response, addr)
                    
        except Exception as e:
            print(f"Error handling DNS query: {e}")
    
    def _create_sinkhole_response(self, query, qname):
        """Create DNS response pointing to sinkhole IP"""
        try:
            # Create DNS response
            response = DNS(
                id=query.id,
                qr=1,  # Response
                aa=1,  # Authoritative
                rd=query.rd,
                ra=1,  # Recursion available
                qd=query.qd,  # Question section
                an=DNSRR(
                    rrname=qname + '.',
                    type='A',
                    ttl=60,
                    rdata=self.sinkhole_ip
                )
            )
            
            return bytes(response)
            
        except Exception as e:
            print(f"Error creating sinkhole response: {e}")
            return None
    
    def _forward_dns_query(self, query_data):
        """Forward DNS query to upstream DNS server"""
        try:
            # Create socket for upstream query
            upstream_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            upstream_socket.settimeout(5.0)
            
            # Send query to upstream DNS
            upstream_socket.sendto(query_data, (self.upstream_dns, 53))
            
            # Receive response
            response_data, _ = upstream_socket.recvfrom(512)
            upstream_socket.close()
            
            return response_data
            
        except socket.timeout:
            print("Upstream DNS query timeout")
            return None
        except Exception as e:
            print(f"Error forwarding DNS query: {e}")
            return None
    
    def add_blocked_domain(self, domain):
        """Add a domain to the block list"""
        self.privacy_engine.blocked_domains.add(domain)
    
    def remove_blocked_domain(self, domain):
        """Remove a domain from the block list"""
        self.privacy_engine.blocked_domains.discard(domain)
    
    def get_stats(self):
        """Get DNS sinkhole statistics"""
        return {
            'queries_received': self.queries_received,
            'queries_blocked': self.queries_blocked,
            'queries_forwarded': self.queries_forwarded
        }
