"""
Packet Capture - Live Packet Sniffing and Processing
"""

import threading
from datetime import datetime
from queue import Queue
import socket
import platform
from scapy.all import sniff, conf
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.layers.dns import DNS
import config
from security.threat_detector import ThreatDetector
from security.threat_blocker import ThreatBlocker
from security.enhanced_threat_blocker import EnhancedThreatBlocker
from security.trusted_manager import TrustedManager


class PacketCapture:
    """Handles packet capture on a network interface"""

    def __init__(self, interface=None, privacy_engine=None):
        """
        Initialize packet capture

        Args:
            interface (str): Network interface name (can be None for Windows L3 capture)
            privacy_engine: Privacy engine instance for threat detection
        """
        self.interface = interface
        self.is_running = False
        self.capture_thread = None
        self.packet_queue = Queue(maxsize=config.MAX_PACKET_BUFFER)
        self.packet_count = 0
        self.local_ip = None
        self.threat_detector = ThreatDetector(privacy_engine=privacy_engine)
        self.threat_blocker = ThreatBlocker()
        self.enhanced_blocker = EnhancedThreatBlocker(mode="block")  # Use enhanced blocker
        self.trusted_manager = TrustedManager()
        self.auto_blocker_enabled = True  # Enable auto-blocking by default for security
        self.use_enhanced_blocking = True  # Use enhanced blocking with REJECT
        
        # Detect Windows and configure scapy accordingly
        self.is_windows = platform.system() == "Windows"
        self.layer2_available = self._check_layer2_availability()

        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            self.local_ip = s.getsockname()[0]
            s.close()
        except Exception as e:
            print(f"Could not get local IP: {e}")
            self.local_ip = None

    def _check_layer2_availability(self):
        """Check if Layer 2 (Ethernet) capture is available"""
        try:
            if "_NotAvailableSocket" in str(conf.L2socket):
                print("⚠️  Layer 2 capture not available - using Layer 3 mode (WinPcap/Npcap missing)")
                # Configure for Layer 3 capture
                conf.use_pcap = False
                conf.sniff_promisc = False
                return False
            return True
        except:
            return False

    def start(self):
        """Start packet capture"""
        if self.is_running:
            return

        self.is_running = True
        self.capture_thread = threading.Thread(target=self._capture_packets, daemon=True)
        self.capture_thread.start()

    def stop(self):
        """Stop packet capture"""
        self.is_running = False
        if self.capture_thread:
            self.capture_thread.join(timeout=2)

    def get_packets(self):
        """
        Get captured packets from queue

        Returns:
            list: List of packet dictionaries
        """
        packets = []
        while not self.packet_queue.empty():
            try:
                packets.append(self.packet_queue.get_nowait())
            except:
                break
        return packets

    def get_malicious_counts(self):
        """
        Get malicious packet counts

        Returns:
            dict: Malicious packet statistics
        """
        return self.threat_detector.get_malicious_counts()

    def set_auto_blocker_state(self, enabled):
        """Set the state of the auto-threat blocker"""
        self.auto_blocker_enabled = enabled
    
    def set_blocking_mode(self, mode="block", use_reject=True):
        """
        Set the blocking mode
        
        Args:
            mode (str): "block" for standard blocking, "deception" for deception mode
            use_reject (bool): If True, use REJECT instead of DROP (more effective)
        """
        self.enhanced_blocker.mode = mode
        self.use_enhanced_blocking = True
        print(f"\n🛡️  Blocking Mode: {mode.upper()}")
        print(f"   REJECT Mode: {'ENABLED' if use_reject else 'DISABLED'}")
        if mode == "deception":
            print("   ⚠️  Deception mode will confuse scanners with REJECT responses")

    def trust_ip(self, ip_address):
        """Add an IP to the trusted list and unblock it"""
        self.trusted_manager.add_trusted_ip(ip_address)
        self.threat_blocker.unblock_ip(ip_address)
        self.enhanced_blocker.unblock_ip(ip_address)
        print(f"✅ IP {ip_address} is now trusted and will not be blocked")

    def block_ip_manually(self, ip_address):
        """Manually block an IP address regardless of auto-blocker state"""
        if self.trusted_manager.is_trusted(ip_address):
            # Remove from trusted list first
            self.trusted_manager.remove_trusted_ip(ip_address)

        # Block using enhanced blocker
        if self.use_enhanced_blocking:
            success = self.enhanced_blocker.block_ip(ip_address, use_reject=True)
        else:
            success = self.threat_blocker.block_ip(ip_address)

        if success:
            print(f"✅ IP {ip_address} has been manually blocked")
        return success

    def unblock_all_ips(self):
        """Unblock all IPs that were blocked"""
        print("\n🔓 Releasing all blocked IPs...")

        # Unblock using both blockers
        self.threat_blocker.unblock_all()
        self.enhanced_blocker.unblock_all()

        print("✅ All IPs have been unblocked")

    def _capture_packets(self):
        """Internal method to capture packets"""
        try:
            if self.layer2_available and self.interface:
                # Full Layer 2 capture with interface
                sniff(
                    iface=self.interface,
                    prn=self._process_packet,
                    store=False,
                    stop_filter=lambda x: not self.is_running
                )
            else:
                # Layer 3 capture (Windows without WinPcap or no interface specified)
                print("🔍 Using Layer 3 capture mode (IP packets only)")
                sniff(
                    prn=self._process_packet,
                    store=False,
                    filter="ip or ip6",  # Only IP packets
                    stop_filter=lambda x: not self.is_running
                )
        except PermissionError:
            error_msg = "Permission denied - Administrator/root privileges required for packet capture"
            print(f"Capture error: {error_msg}")
            self.is_running = False
        except Exception as e:
            print(f"Capture error: {e}")
            if "winpcap" in str(e).lower() or "npcap" in str(e).lower():
                print("\n" + "="*60)
                print("🚨 WINPCAP/NPCAP INSTALLATION REQUIRED")
                print("="*60)
                print("To enable full packet capture on Windows, install Npcap:")
                print("1. Download from: https://npcap.com/#download")
                print("2. Install with 'WinPcap API compatibility' option")
                print("3. Restart the application")
                print("\nAlternatively, this app can work with Layer 3 capture only.")
                print("="*60)
            self.is_running = False

    def _process_packet(self, packet):
        """
        Process captured packet

        Args:
            packet: Scapy packet object
        """
        try:
            self.packet_count += 1

            packet_data = {
                'number': self.packet_count,
                'time': datetime.now().strftime('%H:%M:%S.%f')[:-3],
                'timestamp': datetime.now().timestamp(),
                'src': 'N/A',
                'dst': 'N/A',
                'protocol': 'Unknown',
                'length': len(packet),
                'info': '',
                'direction': 'unknown',
                'raw_packet': packet,
                'src_port': None,
                'dst_port': None,
                'flags': None,
                'ttl': None,
                'capture_mode': 'L2' if self.layer2_available else 'L3'
            }

            # Determine direction
            if IP in packet:
                src_ip = packet[IP].src
                dst_ip = packet[IP].dst

                if self.local_ip:
                    if src_ip == self.local_ip:
                        packet_data['direction'] = 'outgoing'
                    elif dst_ip == self.local_ip:
                        packet_data['direction'] = 'incoming'

            # Extract Ethernet layer info (only available in L2 mode)
            if Ether in packet and self.layer2_available:
                packet_data['src_mac'] = packet[Ether].src
                packet_data['dst_mac'] = packet[Ether].dst

            # Extract IP layer info
            if IP in packet:
                packet_data['src'] = packet[IP].src
                packet_data['dst'] = packet[IP].dst
                packet_data['ttl'] = packet[IP].ttl
                packet_data['ip_version'] = 4

                # TCP
                if TCP in packet:
                    packet_data['protocol'] = 'TCP'
                    packet_data['src_port'] = packet[TCP].sport
                    packet_data['dst_port'] = packet[TCP].dport
                    packet_data['flags'] = self._get_tcp_flags(packet[TCP])
                    packet_data['info'] = f"{packet[TCP].sport} → {packet[TCP].dport} [{packet_data['flags']}]"

                # UDP
                elif UDP in packet:
                    packet_data['protocol'] = 'UDP'
                    packet_data['src_port'] = packet[UDP].sport
                    packet_data['dst_port'] = packet[UDP].dport
                    packet_data['info'] = f"{packet[UDP].sport} → {packet[UDP].dport}"

                    # DNS
                    if DNS in packet:
                        packet_data['protocol'] = 'DNS'
                        try:
                            if packet[DNS].qr == 0:  # Query
                                packet_data['info'] = f"Query: {packet[DNS].qd.qname.decode()}"
                            else:  # Response
                                packet_data['info'] = f"Response"
                        except:
                            pass

                # ICMP
                elif ICMP in packet:
                    packet_data['protocol'] = 'ICMP'
                    packet_data['info'] = f"Type: {packet[ICMP].type}, Code: {packet[ICMP].code}"

            # IPv6
            elif IPv6 in packet:
                packet_data['src'] = packet[IPv6].src
                packet_data['dst'] = packet[IPv6].dst
                packet_data['protocol'] = 'IPv6'
                packet_data['ip_version'] = 6

                if TCP in packet:
                    packet_data['protocol'] = 'TCP (IPv6)'
                    packet_data['src_port'] = packet[TCP].sport
                    packet_data['dst_port'] = packet[TCP].dport
                    packet_data['flags'] = self._get_tcp_flags(packet[TCP])
                    packet_data['info'] = f"{packet[TCP].sport} → {packet[TCP].dport} [{packet_data['flags']}]"

                elif UDP in packet:
                    packet_data['protocol'] = 'UDP (IPv6)'
                    packet_data['src_port'] = packet[UDP].sport
                    packet_data['dst_port'] = packet[UDP].dport
                    packet_data['info'] = f"{packet[UDP].sport} → {packet[UDP].dport}"

            # ARP (only available in L2 mode)
            elif ARP in packet and self.layer2_available:
                packet_data['protocol'] = 'ARP'
                packet_data['src'] = packet[ARP].psrc
                packet_data['dst'] = packet[ARP].pdst
                if packet[ARP].op == 1:
                    packet_data['info'] = f"Who has {packet[ARP].pdst}? Tell {packet[ARP].psrc}"
                elif packet[ARP].op == 2:
                    packet_data['info'] = f"{packet[ARP].psrc} is at {packet[ARP].hwsrc}"

            # Analyze for threats
            threat_info = self.threat_detector.analyze_packet(packet_data)
            packet_data['threat_info'] = threat_info

            # Auto-block if enabled and threat detected
            if self.auto_blocker_enabled and threat_info.get('is_malicious'):
                # For incoming threats, block the source IP
                # For outgoing threats, block the destination IP
                ip_to_block = packet_data.get('src') if packet_data.get('direction') == 'incoming' else packet_data.get('dst')
                
                # Special handling for port scans and floods - always block the attacking IP
                if threat_info.get('threat_type') in ['Port Scan', 'Rapid Port Scan', 'SYN Flood Attack (DoS)', 
                                                       'ACK Flood Attack (DoS)', 'RST Flood Attack (DoS)', 
                                                       'Flood Attack (DoS)', 'DDoS/Flood Attack']:
                    ip_to_block = packet_data.get('src')
                
                if ip_to_block and not self.trusted_manager.is_trusted(ip_to_block):
                    # Check if already blocked to avoid duplicate messages
                    already_blocked = (self.use_enhanced_blocking and self.enhanced_blocker.is_ip_blocked(ip_to_block)) or \
                                     (not self.use_enhanced_blocking and self.threat_blocker.is_ip_blocked(ip_to_block))
                    
                    if not already_blocked:
                        print(f"\n{'='*70}")
                        print(f"🚨 THREAT DETECTED - AUTO-BLOCKING ATTACKER")
                        print(f"{'='*70}")
                        print(f"Malicious IP: {ip_to_block}")
                        print(f"Threat Type: {threat_info.get('threat_type', 'Unknown')}")
                        print(f"Threat Level: {threat_info.get('threat_level', 'unknown').upper()}")
                        print(f"Description: {threat_info.get('threat_description', 'N/A')}")
                        print(f"Direction: {packet_data.get('direction', 'unknown').upper()}")
                        
                        # Use enhanced blocker for better protection
                        if self.use_enhanced_blocking:
                            print(f"\n🛡️  Using Enhanced Blocker (REJECT mode)...")
                            print(f"   This will actively deny connections and confuse scanners")
                            success = self.enhanced_blocker.block_ip(ip_to_block, use_reject=True)
                        else:
                            print(f"\n🛡️  Creating firewall rules to block this IP...")
                            success = self.threat_blocker.block_ip(ip_to_block)
                        
                        if success:
                            print(f"{'='*70}")
                            print(f"✅ BLOCKING SUCCESSFUL")
                            print(f"{'='*70}")
                            print(f"IP {ip_to_block} is now blocked at firewall level")
                            print(f"All future packets from this IP will be rejected")
                            print(f"Scanner will receive connection refused/unreachable messages")
                            print(f"{'='*70}\n")
                            
                            # Mark packet as blocked
                            packet_data['blocked'] = True
                            packet_data['block_timestamp'] = datetime.now().timestamp()
                        else:
                            print(f"❌ Failed to block {ip_to_block}")
                            print(f"   - Check administrator/sudo privileges")
                            print(f"{'='*70}\n")
                            packet_data['blocked'] = False
                    else:
                        # IP already blocked, just mark the packet
                        packet_data['blocked'] = True
                        packet_data['already_blocked'] = True

            # Add to queue
            if not self.packet_queue.full():
                self.packet_queue.put(packet_data)

        except Exception as e:
            print(f"Error processing packet: {e}")

    def _get_tcp_flags(self, tcp_layer):
        """
        Get TCP flags as string

        Args:
            tcp_layer: TCP layer from packet

        Returns:
            str: Flags string (e.g., "SYN", "ACK", "PSH, ACK")
        """
        flags = []
        if tcp_layer.flags.F:
            flags.append('FIN')
        if tcp_layer.flags.S:
            flags.append('SYN')
        if tcp_layer.flags.R:
            flags.append('RST')
        if tcp_layer.flags.P:
            flags.append('PSH')
        if tcp_layer.flags.A:
            flags.append('ACK')
        if tcp_layer.flags.U:
            flags.append('URG')
        if tcp_layer.flags.E:
            flags.append('ECE')
        if tcp_layer.flags.C:
            flags.append('CWR')

        return ', '.join(flags) if flags else 'None'
