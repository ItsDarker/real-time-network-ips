"""
Packet Analyzer - Detailed Packet Analysis and Information Extraction
"""

import struct
from scapy.all import Raw
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.layers.dns import DNS
try:
    from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse
except ImportError:
    HTTP = HTTPRequest = HTTPResponse = None
from utils.geolocation import GeoLocator
from utils.encryption_detector import EncryptionDetector
from security.fingerprint_detector import FingerprintDetector
import config


class PacketAnalyzer:
    """Analyzes packets for detailed information"""

    def __init__(self):
        self.geo_locator = GeoLocator() if config.GEOIP_ENABLED else None
        self.encryption_detector = EncryptionDetector()
        self.fingerprint_detector = FingerprintDetector()

    def analyze_packet(self, packet_data):
        """
        Perform detailed analysis of a packet

        Args:
            packet_data (dict): Packet data dictionary

        Returns:
            dict: Analysis results
        """
        analysis = {
            'protocol_details': {},
            'src_geo': None,
            'dst_geo': None,
            'encryption': None,
            'fingerprinting': None,
            'raw_data': '',
            'layer_info': []
        }

        packet = packet_data.get('raw_packet')
        if not packet:
            return analysis

        # Analyze protocol-specific details
        analysis['protocol_details'] = self._analyze_protocol(packet, packet_data)

        # Get geolocation for IP addresses
        if self.geo_locator:
            src_ip = packet_data.get('src')
            dst_ip = packet_data.get('dst')

            # Enhanced geolocation with hop count and routing info
            if src_ip:
                if self._is_public_ip(src_ip):
                    analysis['src_geo'] = self.geo_locator.get_location(src_ip)
                else:
                    analysis['src_geo'] = self._get_local_ip_info(src_ip)

            if dst_ip:
                if self._is_public_ip(dst_ip):
                    analysis['dst_geo'] = self.geo_locator.get_location(dst_ip)
                else:
                    analysis['dst_geo'] = self._get_local_ip_info(dst_ip)

        # Add hop count and routing information
        analysis['routing_info'] = self._analyze_routing(packet, packet_data)

        # Detect encryption
        analysis['encryption'] = self.encryption_detector.detect_encryption(packet, packet_data)

        # Detect fingerprinting
        analysis['fingerprinting'] = self.fingerprint_detector.analyze_packet(packet)

        # Generate raw data view
        analysis['raw_data'] = self._generate_raw_data(packet)

        # Get layer information
        analysis['layer_info'] = self._get_layer_info(packet)

        return analysis

    def _analyze_protocol(self, packet, packet_data):
        """
        Analyze protocol-specific details

        Args:
            packet: Scapy packet
            packet_data (dict): Packet data

        Returns:
            dict: Protocol details
        """
        details = {}

        # Ethernet layer
        if Ether in packet:
            details['Ethernet Type'] = hex(packet[Ether].type)
            details['Source MAC'] = packet[Ether].src
            details['Destination MAC'] = packet[Ether].dst

        # IP layer
        if IP in packet:
            details['IP Version'] = packet[IP].version
            details['Header Length'] = packet[IP].ihl * 4
            details['TOS'] = hex(packet[IP].tos)
            details['Total Length'] = packet[IP].len
            details['Identification'] = packet[IP].id
            details['Flags'] = self._get_ip_flags(packet[IP])
            details['Fragment Offset'] = packet[IP].frag
            details['TTL'] = packet[IP].ttl
            details['Protocol'] = packet[IP].proto
            details['Checksum'] = hex(packet[IP].chksum)
            details['Source IP'] = packet[IP].src
            details['Destination IP'] = packet[IP].dst

        # IPv6 layer
        elif IPv6 in packet:
            details['IP Version'] = 6
            details['Traffic Class'] = packet[IPv6].tc
            details['Flow Label'] = packet[IPv6].fl
            details['Payload Length'] = packet[IPv6].plen
            details['Next Header'] = packet[IPv6].nh
            details['Hop Limit'] = packet[IPv6].hlim
            details['Source IP'] = packet[IPv6].src
            details['Destination IP'] = packet[IPv6].dst

        # TCP layer
        if TCP in packet:
            details['Source Port'] = packet[TCP].sport
            details['Destination Port'] = packet[TCP].dport
            details['Sequence Number'] = packet[TCP].seq
            details['Acknowledgment Number'] = packet[TCP].ack
            details['Data Offset'] = packet[TCP].dataofs * 4
            details['Flags'] = packet_data.get('flags', 'N/A')
            details['Window Size'] = packet[TCP].window
            details['Checksum'] = hex(packet[TCP].chksum)
            details['Urgent Pointer'] = packet[TCP].urgptr

            # Common port identification
            port_service = self._identify_service(packet[TCP].dport)
            if port_service:
                details['Service (Dst Port)'] = port_service

            port_service = self._identify_service(packet[TCP].sport)
            if port_service:
                details['Service (Src Port)'] = port_service

        # UDP layer
        elif UDP in packet:
            details['Source Port'] = packet[UDP].sport
            details['Destination Port'] = packet[UDP].dport
            details['Length'] = packet[UDP].len
            details['Checksum'] = hex(packet[UDP].chksum)

            # Common port identification
            port_service = self._identify_service(packet[UDP].dport)
            if port_service:
                details['Service (Dst Port)'] = port_service

            port_service = self._identify_service(packet[UDP].sport)
            if port_service:
                details['Service (Src Port)'] = port_service

        # ICMP layer
        elif ICMP in packet:
            details['Type'] = packet[ICMP].type
            details['Code'] = packet[ICMP].code
            details['Checksum'] = hex(packet[ICMP].chksum)
            details['ID'] = packet[ICMP].id if hasattr(packet[ICMP], 'id') else 'N/A'
            details['Sequence'] = packet[ICMP].seq if hasattr(packet[ICMP], 'seq') else 'N/A'

        # DNS layer
        if DNS in packet:
            details['Transaction ID'] = packet[DNS].id
            details['Query/Response'] = 'Response' if packet[DNS].qr else 'Query'
            details['Opcode'] = packet[DNS].opcode
            details['Questions'] = packet[DNS].qdcount
            details['Answers'] = packet[DNS].ancount
            details['Authority RRs'] = packet[DNS].nscount
            details['Additional RRs'] = packet[DNS].arcount

        # ARP layer
        if ARP in packet:
            details['Hardware Type'] = packet[ARP].hwtype
            details['Protocol Type'] = hex(packet[ARP].ptype)
            details['Hardware Size'] = packet[ARP].hwlen
            details['Protocol Size'] = packet[ARP].plen
            details['Opcode'] = 'Request' if packet[ARP].op == 1 else 'Reply'
            details['Sender MAC'] = packet[ARP].hwsrc
            details['Sender IP'] = packet[ARP].psrc
            details['Target MAC'] = packet[ARP].hwdst
            details['Target IP'] = packet[ARP].pdst

        return details

    def _get_ip_flags(self, ip_layer):
        """Get IP flags"""
        flags = []
        if ip_layer.flags.DF:
            flags.append("Don't Fragment")
        if ip_layer.flags.MF:
            flags.append("More Fragments")
        return ', '.join(flags) if flags else 'None'

    def _identify_service(self, port):
        """Identify common services by port number"""
        common_ports = {
            20: 'FTP-DATA',
            21: 'FTP',
            22: 'SSH',
            23: 'Telnet',
            25: 'SMTP',
            53: 'DNS',
            67: 'DHCP Server',
            68: 'DHCP Client',
            80: 'HTTP',
            110: 'POP3',
            143: 'IMAP',
            443: 'HTTPS',
            445: 'SMB',
            465: 'SMTPS',
            587: 'SMTP (Submission)',
            993: 'IMAPS',
            995: 'POP3S',
            3306: 'MySQL',
            3389: 'RDP',
            5432: 'PostgreSQL',
            5900: 'VNC',
            8080: 'HTTP-Proxy',
            8443: 'HTTPS-Alt'
        }
        return common_ports.get(port)

    def _is_public_ip(self, ip):
        """Check if IP is public (not private/local)"""
        try:
            import ipaddress
            ip_obj = ipaddress.ip_address(ip)
            return ip_obj.is_global
        except ValueError:
            return False

    def _get_local_ip_info(self, ip):
        """Get information for local/private IP addresses"""
        try:
            import ipaddress
            ip_obj = ipaddress.ip_address(ip)
            
            info = {
                'ip': ip,
                'country': 'Local Network',
                'region': 'Private Network',
                'city': 'Local',
                'lat': 0,
                'lon': 0,
                'isp': 'Local Network',
                'org': 'Private Network',
                'timezone': 'Local'
            }
            
            # Classify private network ranges
            if ip_obj.is_loopback:
                info['country'] = 'Localhost'
                info['region'] = 'Loopback Interface'
                info['city'] = 'Local Machine'
                info['org'] = 'Loopback (127.0.0.0/8)'
            elif ip_obj.is_link_local:
                info['region'] = 'Link-Local'
                info['org'] = 'Link-Local (169.254.0.0/16)'
            elif ip_obj.is_multicast:
                info['region'] = 'Multicast'
                info['org'] = 'Multicast Address'
            elif str(ip).startswith('192.168.'):
                info['org'] = 'Private Class C (192.168.0.0/16)'
            elif str(ip).startswith('10.'):
                info['org'] = 'Private Class A (10.0.0.0/8)'
            elif str(ip).startswith('172.'):
                # Check if it's in 172.16-172.31 range
                octets = str(ip).split('.')
                if len(octets) >= 2 and 16 <= int(octets[1]) <= 31:
                    info['org'] = 'Private Class B (172.16.0.0/12)'
                else:
                    info['org'] = 'Public IP Range'
            
            return info
            
        except Exception as e:
            print(f"Error analyzing local IP {ip}: {e}")
            return None

    def _analyze_routing(self, packet, packet_data):
        """Analyze routing information including hop count estimation"""
        routing_info = {
            'estimated_hops': 'Unknown',
            'hop_analysis': 'N/A',
            'initial_ttl_guess': 'Unknown',
            'distance_info': 'Unknown'
        }
        
        try:
            # Get TTL from IP layer
            ttl = None
            initial_ttl_options = [32, 64, 128, 255]  # Common initial TTL values
            
            if IP in packet:
                ttl = packet[IP].ttl
            elif IPv6 in packet:
                ttl = packet[IPv6].hlim  # Hop Limit in IPv6
            
            if ttl is not None:
                # Estimate initial TTL and hops
                likely_initial_ttl = None
                for initial in sorted(initial_ttl_options):
                    if ttl <= initial:
                        likely_initial_ttl = initial
                        break
                
                if likely_initial_ttl:
                    estimated_hops = likely_initial_ttl - ttl
                    routing_info['estimated_hops'] = estimated_hops
                    routing_info['initial_ttl_guess'] = likely_initial_ttl
                    
                    # Provide hop analysis
                    if estimated_hops == 0:
                        routing_info['hop_analysis'] = 'Direct connection or same subnet'
                        routing_info['distance_info'] = 'Very close (same network)'
                    elif estimated_hops <= 3:
                        routing_info['hop_analysis'] = 'Local network or nearby'
                        routing_info['distance_info'] = 'Close (local routing)'
                    elif estimated_hops <= 10:
                        routing_info['hop_analysis'] = 'Regional network'
                        routing_info['distance_info'] = 'Medium distance (regional ISP)'
                    elif estimated_hops <= 20:
                        routing_info['hop_analysis'] = 'Cross-country or international'
                        routing_info['distance_info'] = 'Far (multiple ISP hops)'
                    else:
                        routing_info['hop_analysis'] = 'Very distant or complex routing'
                        routing_info['distance_info'] = 'Very far (many intermediate nodes)'
                else:
                    routing_info['estimated_hops'] = f'TTL too low ({ttl})'
                    routing_info['hop_analysis'] = 'Unable to estimate - TTL may have been modified'
                    
            # Add direction-specific routing info
            direction = packet_data.get('direction', 'unknown')
            if direction == 'outgoing':
                routing_info['traffic_direction'] = 'Outbound - packets leaving your network'
            elif direction == 'incoming':
                routing_info['traffic_direction'] = 'Inbound - packets entering your network'
            else:
                routing_info['traffic_direction'] = 'Unknown direction'
                
        except Exception as e:
            print(f"Error analyzing routing: {e}")
            routing_info['hop_analysis'] = f'Error analyzing routing: {e}'
        
        return routing_info

    def _generate_raw_data(self, packet):
        """Generate hexdump-style raw data view"""
        try:
            raw_bytes = bytes(packet)
            hex_dump = []

            for i in range(0, len(raw_bytes), 16):
                chunk = raw_bytes[i:i+16]

                # Hex representation
                hex_part = ' '.join(f'{b:02x}' for b in chunk)
                hex_part = hex_part.ljust(48)

                # ASCII representation
                ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)

                # Offset
                offset = f'{i:04x}'

                hex_dump.append(f'{offset}  {hex_part}  {ascii_part}')

            return '\n'.join(hex_dump)
        except:
            return "Unable to generate raw data view"

    def _get_layer_info(self, packet):
        """Get information about packet layers"""
        layers = []
        counter = 0

        layer = packet
        while layer:
            counter += 1
            layer_name = layer.__class__.__name__
            layers.append({
                'number': counter,
                'name': layer_name,
                'summary': layer.summary()
            })

            if hasattr(layer, 'payload'):
                layer = layer.payload
                if isinstance(layer, type(None)) or layer.__class__.__name__ == 'NoPayload':
                    break
            else:
                break

        return layers
