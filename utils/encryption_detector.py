"""
Encryption Detector - Detect encryption methods in packets
"""

from scapy.layers.inet import TCP, UDP
try:
    from scapy.layers.tls.all import TLS
except ImportError:
    try:
        from scapy.layers.tls.record import TLS
    except ImportError:
        TLS = None


class EncryptionDetector:
    """Detects encryption methods used in network traffic"""

    def __init__(self):
        self.tls_ports = {443, 8443, 993, 995, 465, 990, 5061}
        self.ssh_port = 22

    def detect_encryption(self, packet, packet_data):
        """
        Detect encryption method used in packet

        Args:
            packet: Scapy packet
            packet_data (dict): Packet data dictionary

        Returns:
            dict: Encryption information
        """
        encryption_info = {
            'encrypted': False,
            'method': None,
            'version': None,
            'cipher': None,
            'details': None
        }

        try:
            # Check for TLS/SSL
            if TLS is not None and TLS in packet:
                encryption_info['encrypted'] = True
                encryption_info['method'] = 'TLS/SSL'
                encryption_info = self._analyze_tls(packet, encryption_info)
                return encryption_info

            # Check TCP ports commonly used for encrypted traffic
            if TCP in packet:
                dst_port = packet[TCP].dport
                src_port = packet[TCP].sport

                # HTTPS
                if dst_port in self.tls_ports or src_port in self.tls_ports:
                    encryption_info['encrypted'] = True
                    if dst_port == 443 or src_port == 443:
                        encryption_info['method'] = 'HTTPS'
                        encryption_info['details'] = 'Port 443 - Likely TLS/SSL encrypted'
                    elif dst_port == 993 or src_port == 993:
                        encryption_info['method'] = 'IMAPS'
                        encryption_info['details'] = 'Port 993 - IMAP over TLS/SSL'
                    elif dst_port == 995 or src_port == 995:
                        encryption_info['method'] = 'POP3S'
                        encryption_info['details'] = 'Port 995 - POP3 over TLS/SSL'
                    elif dst_port == 465 or src_port == 465:
                        encryption_info['method'] = 'SMTPS'
                        encryption_info['details'] = 'Port 465 - SMTP over TLS/SSL'
                    else:
                        encryption_info['method'] = 'TLS/SSL'
                        encryption_info['details'] = f'Port {dst_port or src_port} - Likely encrypted'

                # SSH
                elif dst_port == 22 or src_port == 22:
                    encryption_info['encrypted'] = True
                    encryption_info['method'] = 'SSH'
                    encryption_info['details'] = 'Port 22 - SSH encrypted connection'

                # Check for potential encrypted payload
                elif self._has_encrypted_payload(packet):
                    encryption_info['encrypted'] = True
                    encryption_info['method'] = 'Unknown'
                    encryption_info['details'] = 'Potential encrypted payload detected'

            # Check UDP
            elif UDP in packet:
                dst_port = packet[UDP].dport
                src_port = packet[UDP].sport

                # DTLS (UDP version of TLS)
                if dst_port in self.tls_ports or src_port in self.tls_ports:
                    encryption_info['encrypted'] = True
                    encryption_info['method'] = 'DTLS'
                    encryption_info['details'] = 'Datagram TLS - UDP encrypted'

                # IPsec/VPN ports
                elif dst_port in [500, 4500] or src_port in [500, 4500]:
                    encryption_info['encrypted'] = True
                    encryption_info['method'] = 'IPsec/IKE'
                    encryption_info['details'] = 'IPsec or IKE encrypted VPN traffic'

        except Exception as e:
            print(f"Encryption detection error: {e}")

        return encryption_info

    def _analyze_tls(self, packet, encryption_info):
        """
        Analyze TLS packet for detailed information

        Args:
            packet: Scapy packet with TLS layer
            encryption_info (dict): Encryption info dictionary

        Returns:
            dict: Updated encryption info
        """
        try:
            tls_layer = packet[TLS]

            # Try to extract TLS version
            if hasattr(tls_layer, 'version'):
                version = tls_layer.version
                version_map = {
                    0x0300: 'SSL 3.0',
                    0x0301: 'TLS 1.0',
                    0x0302: 'TLS 1.1',
                    0x0303: 'TLS 1.2',
                    0x0304: 'TLS 1.3'
                }
                encryption_info['version'] = version_map.get(version, f'Unknown ({hex(version)})')

            # Try to extract cipher suite
            if hasattr(tls_layer, 'cipher'):
                encryption_info['cipher'] = str(tls_layer.cipher)

            encryption_info['details'] = f"TLS/SSL encrypted connection"

        except Exception as e:
            print(f"TLS analysis error: {e}")

        return encryption_info

    def _has_encrypted_payload(self, packet):
        """
        Check if packet likely contains encrypted payload based on entropy

        Args:
            packet: Scapy packet

        Returns:
            bool: True if likely encrypted
        """
        try:
            from scapy.all import Raw
            import math
            from collections import Counter

            if Raw in packet:
                payload = bytes(packet[Raw])

                # Skip if payload is too small
                if len(payload) < 50:
                    return False

                # Calculate Shannon entropy
                counter = Counter(payload)
                length = len(payload)
                entropy = 0

                for count in counter.values():
                    probability = count / length
                    entropy -= probability * math.log2(probability)

                # High entropy (> 7.0) suggests encryption
                # Maximum entropy is 8.0 for random data
                if entropy > 7.0:
                    return True

        except Exception as e:
            print(f"Entropy calculation error: {e}")

        return False

    def get_encryption_summary(self, encryption_info):
        """
        Get human-readable encryption summary

        Args:
            encryption_info (dict): Encryption information

        Returns:
            str: Summary string
        """
        if not encryption_info or not encryption_info.get('encrypted'):
            return "Not Encrypted"

        method = encryption_info.get('method', 'Unknown')
        version = encryption_info.get('version')
        cipher = encryption_info.get('cipher')

        summary = method

        if version:
            summary += f" ({version})"

        if cipher:
            summary += f" - Cipher: {cipher}"

        return summary
