"""
Threat Detector - Identifies malicious and suspicious network activity
"""

import re
from datetime import datetime, timedelta
from collections import defaultdict


class ThreatDetector:
    """Detects various types of network threats and malicious activity"""

    def __init__(self, privacy_engine=None):
        # Privacy engine integration
        self.privacy_engine = privacy_engine
        
        # Malicious packet counters
        self.malicious_count_incoming = 0
        self.malicious_count_outgoing = 0
        self.total_malicious = 0

        # Known malicious patterns
        self.malicious_ports = {
            31337: "Back Orifice Trojan",
            12345: "NetBus Trojan",
            27374: "SubSeven Trojan",
            6667: "IRC Bot (potential)",
            6666: "IRC Bot (potential)",
            1337: "Common backdoor port",
            2222: "Common SSH backdoor",
            4444: "Common backdoor/Metasploit",
            5555: "Common backdoor port",
            7777: "Common backdoor port",
            8888: "Common backdoor port",
            9999: "Common backdoor port",
            3389: "RDP (risky if exposed)",
            445: "SMB (risky if exposed)",
            135: "RPC (risky if exposed)",
            139: "NetBIOS (risky if exposed)"
        }

        # Suspicious protocols
        self.suspicious_protocols = {
            'Telnet': "Unencrypted remote access",
            'FTP': "Unencrypted file transfer",
            'HTTP': "Unencrypted web traffic (check if sensitive)"
        }

        # Attack patterns
        self.attack_signatures = {
            'sql_injection': [
                r"(?i)(union.*select|select.*from|insert.*into|delete.*from|drop.*table)",
                r"(?i)(or\s+1\s*=\s*1|'\s*or\s*'1'\s*=\s*'1)",
                r"(?i)(exec\s*\(|execute\s*\(|xp_cmdshell)"
            ],
            'xss': [
                r"(?i)(<script|javascript:|onerror=|onload=)",
                r"(?i)(<iframe|<object|<embed)"
            ],
            'command_injection': [
                r"(?i)(;|\||&&)\s*(ls|cat|wget|curl|nc|bash|sh)",
                r"(?i)(\$\(|\`|eval\()"
            ],
            'directory_traversal': [
                r"(\.\./|\.\.\\){2,}",
                r"(?i)(etc/passwd|windows/system32)"
            ]
        }

        # Tracking for rate-based detection
        self.connection_tracker = defaultdict(list)
        self.port_scan_tracker = defaultdict(set)
        self.failed_connections = defaultdict(int)

        # Thresholds - ULTRA AGGRESSIVE MODE for immediate detection
        self.PORT_SCAN_THRESHOLD = 2  # ports in short time (ULTRA LOW - detect after just 2 ports!)
        self.FLOOD_THRESHOLD = 50  # packets per second
        self.FAILED_CONNECTION_THRESHOLD = 3
        self.SYN_FLOOD_PACKET_THRESHOLD = 5  # packets to same port = flood (ULTRA LOW - detect after just 5 packets!)
        self.DETECTION_WINDOW = 10  # seconds (very short window for instant detection)
        
        # Track connection attempts for faster scan detection
        self.connection_attempts = defaultdict(lambda: {
            'ports': set(), 
            'syn_count': 0, 
            'last_seen': 0,
            'port_timestamps': defaultdict(list),  # Track when each port was accessed
            'total_packets': 0,
            'first_seen': 0  # Track when first packet was seen
        })

    def analyze_packet(self, packet_data):
        """
        Analyze a packet for threats

        Args:
            packet_data (dict): Packet information

        Returns:
            dict: Threat analysis result
        """
        threat_info = {
            'is_malicious': False,
            'threat_level': 'safe',  # safe, low, medium, high, critical
            'threat_type': None,
            'threat_description': '',
            'recommendations': [],
            'indicators': []
        }

        # Check privacy tracking first
        if self.privacy_engine:
            privacy_check = self._check_tracking_domains(packet_data)
            if privacy_check and privacy_check['is_malicious']:
                threat_info = self._merge_threats(threat_info, privacy_check)
        
        # Check multiple threat types
        checks = [
            self._check_malicious_port,
            self._check_suspicious_protocol,
            self._check_payload_attacks,
            self._check_port_scan,
            self._check_flood_attack,
            self._check_suspicious_flags,
            self._check_unusual_packet_size,
            self._check_suspicious_destination,
            self._check_backdoor_communication,
            self._check_data_exfiltration
        ]

        for check in checks:
            result = check(packet_data)
            if result and result['is_malicious']:
                threat_info = self._merge_threats(threat_info, result)

        # Update malicious packet counters
        if threat_info['is_malicious']:
            self.total_malicious += 1
            direction = packet_data.get('direction', '')
            if direction == 'incoming':
                self.malicious_count_incoming += 1
            elif direction == 'outgoing':
                self.malicious_count_outgoing += 1

        return threat_info

    def _check_malicious_port(self, packet_data):
        """Check for known malicious ports"""
        threat_info = {'is_malicious': False}

        src_port = packet_data.get('src_port')
        dst_port = packet_data.get('dst_port')

        for port in [src_port, dst_port]:
            if port in self.malicious_ports:
                description = self.malicious_ports[port]
                return {
                    'is_malicious': True,
                    'threat_level': 'high',
                    'threat_type': 'Trojan/Backdoor',
                    'threat_description': f'Known malicious port {port}: {description}',
                    'recommendations': [
                        f'Block port {port} immediately',
                        'Scan system for malware',
                        'Check running processes',
                        'Review firewall rules'
                    ],
                    'indicators': [f'Port: {port}', f'Description: {description}']
                }

        return threat_info

    def _check_suspicious_protocol(self, packet_data):
        """Check for insecure protocols"""
        threat_info = {'is_malicious': False}

        protocol = packet_data.get('protocol', '')
        dst_port = packet_data.get('dst_port')

        # Check for unencrypted protocols
        if dst_port == 23 or 'telnet' in protocol.lower():
            return {
                'is_malicious': True,
                'threat_level': 'medium',
                'threat_type': 'Insecure Protocol',
                'threat_description': 'Telnet detected - unencrypted remote access',
                'recommendations': [
                    'Use SSH instead of Telnet',
                    'Disable Telnet service',
                    'Credentials may be exposed'
                ],
                'indicators': ['Protocol: Telnet', 'Port: 23']
            }

        if dst_port == 21:
            return {
                'is_malicious': True,
                'threat_level': 'low',
                'threat_type': 'Insecure Protocol',
                'threat_description': 'FTP detected - unencrypted file transfer',
                'recommendations': [
                    'Use SFTP or FTPS instead',
                    'Credentials transmitted in plaintext'
                ],
                'indicators': ['Protocol: FTP', 'Port: 21']
            }

        return threat_info

    def _check_payload_attacks(self, packet_data):
        """Check packet payload for attack patterns"""
        threat_info = {'is_malicious': False}

        payload = packet_data.get('info', '')
        if not payload:
            return threat_info

        # Check for SQL injection
        for pattern in self.attack_signatures['sql_injection']:
            if re.search(pattern, payload):
                return {
                    'is_malicious': True,
                    'threat_level': 'critical',
                    'threat_type': 'SQL Injection Attack',
                    'threat_description': 'SQL injection pattern detected in packet payload',
                    'recommendations': [
                        'Block source IP immediately',
                        'Check web application logs',
                        'Update WAF rules',
                        'Validate and sanitize all inputs',
                        'Use parameterized queries'
                    ],
                    'indicators': ['Pattern: SQL injection', f'Payload: {payload[:100]}']
                }

        # Check for XSS
        for pattern in self.attack_signatures['xss']:
            if re.search(pattern, payload):
                return {
                    'is_malicious': True,
                    'threat_level': 'high',
                    'threat_type': 'Cross-Site Scripting (XSS)',
                    'threat_description': 'XSS attack pattern detected',
                    'recommendations': [
                        'Implement input validation',
                        'Encode output data',
                        'Use Content Security Policy',
                        'Update web application'
                    ],
                    'indicators': ['Pattern: XSS', f'Payload: {payload[:100]}']
                }

        # Check for command injection
        for pattern in self.attack_signatures['command_injection']:
            if re.search(pattern, payload):
                return {
                    'is_malicious': True,
                    'threat_level': 'critical',
                    'threat_type': 'Command Injection',
                    'threat_description': 'Command injection attempt detected',
                    'recommendations': [
                        'Block source IP immediately',
                        'Validate all user inputs',
                        'Use allowlists for commands',
                        'Review system logs for compromise'
                    ],
                    'indicators': ['Pattern: Command injection', f'Payload: {payload[:100]}']
                }

        # Check for directory traversal
        for pattern in self.attack_signatures['directory_traversal']:
            if re.search(pattern, payload):
                return {
                    'is_malicious': True,
                    'threat_level': 'high',
                    'threat_type': 'Directory Traversal',
                    'threat_description': 'Directory traversal attack detected',
                    'recommendations': [
                        'Validate file paths',
                        'Use allowlists for file access',
                        'Implement proper access controls'
                    ],
                    'indicators': ['Pattern: Directory traversal', f'Payload: {payload[:100]}']
                }

        return threat_info

    def _check_port_scan(self, packet_data):
        """Detect port scanning activity"""
        threat_info = {'is_malicious': False}

        src_ip = packet_data.get('src')
        dst_port = packet_data.get('dst_port')
        flags = packet_data.get('flags', '')
        protocol = packet_data.get('protocol', '')
        timestamp = packet_data.get('timestamp', datetime.now().timestamp())

        if not src_ip or not dst_port:
            return threat_info

        # Track ports accessed by this IP
        self.port_scan_tracker[src_ip].add(dst_port)
        
        # Update connection tracking for this IP
        conn_data = self.connection_attempts[src_ip]
        
        # Set first_seen if this is the first packet from this IP
        if conn_data['first_seen'] == 0:
            conn_data['first_seen'] = timestamp
        
        conn_data['ports'].add(dst_port)
        conn_data['last_seen'] = timestamp
        conn_data['total_packets'] += 1
        
        # Track timestamps per port to detect floods vs scans
        conn_data['port_timestamps'][dst_port].append(timestamp)
        
        # Count SYN packets (typical of SYN scans)
        if 'TCP' in protocol and 'SYN' in flags and 'ACK' not in flags:
            conn_data['syn_count'] += 1
        
        # Clean old entries (older than DETECTION_WINDOW * 2 to keep history)
        cleanup_cutoff = timestamp - (self.DETECTION_WINDOW * 2)
        stale_ips = [ip for ip, data in self.connection_attempts.items() 
                     if data['last_seen'] < cleanup_cutoff]
        for ip in stale_ips:
            del self.connection_attempts[ip]
            if ip in self.port_scan_tracker:
                del self.port_scan_tracker[ip]
        
        # Clean old timestamps from port_timestamps (use DETECTION_WINDOW for active detection)
        detection_cutoff = timestamp - self.DETECTION_WINDOW
        for port in list(conn_data['port_timestamps'].keys()):
            conn_data['port_timestamps'][port] = [
                ts for ts in conn_data['port_timestamps'][port] if ts > detection_cutoff
            ]
            if not conn_data['port_timestamps'][port]:
                del conn_data['port_timestamps'][port]

        # Get scan statistics
        scanned_ports = sorted(list(self.port_scan_tracker[src_ip]))
        num_ports = len(scanned_ports)
        
        # ==========================================
        # DETECT SYN FLOOD (hping3 --flood style)
        # ==========================================
        # Priority Detection: Check FIRST for flood attacks before port scans
        # Flood pattern: Many packets to SAME port(s)
        
        # Check each port for flood activity
        for port, timestamps in conn_data['port_timestamps'].items():
            packets_to_port = len(timestamps)
            
            # ULTRA LOW threshold for instant detection: >= 5 packets to same port
            if packets_to_port >= self.SYN_FLOOD_PACKET_THRESHOLD:
                # Calculate rate
                if len(timestamps) > 1:
                    time_span = timestamps[-1] - timestamps[0]
                    rate = packets_to_port / max(time_span, 0.1)
                else:
                    rate = packets_to_port
                
                # Determine attack type based on flags
                attack_type = "SYN Flood Attack (DoS)"
                if 'SYN' in flags and 'ACK' not in flags:
                    attack_type = "SYN Flood Attack (DoS)"
                elif 'ACK' in flags:
                    attack_type = "ACK Flood Attack (DoS)"
                elif 'RST' in flags:
                    attack_type = "RST Flood Attack (DoS)"
                else:
                    attack_type = "Flood Attack (DoS)"
                
                # Additional verification: Check if truly a flood (not just retransmissions)
                # Real floods have high packet rate
                is_high_rate = rate > 0.5  # More than 0.5 packets/sec indicates flood
                
                # If attacking only 1-2 ports with high rate, it's definitely a flood
                is_flood_pattern = (num_ports <= 2 and is_high_rate) or (num_ports <= 3 and packets_to_port >= 20)
                
                if is_flood_pattern or packets_to_port >= 20:
                    return {
                        'is_malicious': True,
                        'threat_level': 'critical',
                        'threat_type': attack_type,
                        'threat_description': f'{attack_type} detected from {src_ip} targeting port {port}',
                        'recommendations': [
                            f'🚨 CRITICAL: Block IP {src_ip} immediately',
                            f'Flood attack in progress - {packets_to_port} packets to port {port}',
                            'Enable SYN cookies on the system',
                            'Enable rate limiting on firewall',
                            'This is a Denial of Service (DoS) attack',
                            'Contact ISP if attack persists',
                            'Enable DDoS mitigation services'
                        ],
                        'indicators': [
                            f'Source IP: {src_ip}',
                            f'Target Port: {port}',
                            f'Packets sent: {packets_to_port}',
                            f'Attack Rate: {rate:.1f} packets/sec',
                            f'Attack Type: DoS/DDoS',
                            f'Tool Signature: Likely hping3, hping2, or similar flooding tool',
                            f'Pattern: Repeated packets to same port (FLOOD)',
                            f'Time Window: {self.DETECTION_WINDOW}s',
                            f'Ports Targeted: {num_ports}'
                        ]
                    }
        
        # ==========================================
        # DETECT PORT SCAN (nmap, masscan style)
        # ==========================================
        # Port scan pattern: Packets to MULTIPLE DIFFERENT ports (not flood to same port)
        # This check runs AFTER flood detection, so if we get here, it's not a flood
        
        # Pattern 1: Multiple ports scanned (standard detection)
        # ULTRA AGGRESSIVE: Trigger on 2+ ports (immediate detection)
        if num_ports >= self.PORT_SCAN_THRESHOLD:
            port_list = ', '.join(map(str, scanned_ports[:20]))  # Show first 20 ports
            if num_ports > 20:
                port_list += f'... (+{num_ports - 20} more)'
            
            # Determine scan type
            scan_type = 'Port Scan'
            if conn_data['syn_count'] > self.PORT_SCAN_THRESHOLD:
                scan_type = 'SYN Scan (Stealth)'
            
            # Create detailed indicators with all scanned ports
            indicators = [
                f'Source IP: {src_ip}',
                f'Total ports scanned: {num_ports}',
                f'Scanned ports: {port_list}',
                f'SYN packets sent: {conn_data["syn_count"]}',
                'Attack type: Network reconnaissance',
                f'Pattern: {scan_type}'
            ]
            
            return {
                'is_malicious': True,
                'threat_level': 'high',
                'threat_type': 'Port Scan',
                'threat_description': f'{scan_type} detected from {src_ip} - {num_ports} ports targeted',
                'recommendations': [
                    f'🚨 Block IP {src_ip} immediately',
                    'Enable IDS/IPS protection',
                    'Review firewall rules and logging',
                    'Monitor for further reconnaissance activity',
                    'Check system logs for intrusion attempts',
                    'This is likely an attacker performing reconnaissance'
                ],
                'indicators': indicators
            }
        
        # Pattern 2: Rapid SYN scanning across MULTIPLE ports (masscan style)
        # Must be scanning different ports, not flooding same port
        # ULTRA AGGRESSIVE: Just 3 SYN packets across 2 ports triggers detection
        if conn_data['syn_count'] >= 3 and num_ports >= 2:
            return {
                'is_malicious': True,
                'threat_level': 'high',
                'threat_type': 'Rapid Port Scan',
                'threat_description': f'Rapid SYN scan detected from {src_ip} - {conn_data["syn_count"]} SYN packets across {num_ports} ports',
                'recommendations': [
                    f'🚨 Block IP {src_ip} immediately',
                    'Aggressive port scanning in progress',
                    'Likely using masscan, unicornscan, or nmap -T5',
                    'Enable IDS/IPS protection'
                ],
                'indicators': [
                    f'Source IP: {src_ip}',
                    f'SYN packets: {conn_data["syn_count"]}',
                    f'Ports targeted: {num_ports}',
                    f'Scanned ports: {", ".join(map(str, scanned_ports[:10]))}{"..." if num_ports > 10 else ""}',
                    'Pattern: High-speed port scanning',
                    'Tool Signature: Likely masscan or nmap with aggressive timing'
                ]
            }
        
        # Pattern 3: Sequential port scanning (common in nmap default scans)
        # ULTRA AGGRESSIVE: Detect with just 2 ports if they match scan patterns
        if num_ports >= 2:
            # Check if ports are sequential or follow common scan patterns
            sequential = all(scanned_ports[i+1] - scanned_ports[i] <= 5 
                           for i in range(min(3, len(scanned_ports)-1)))
            
            # Check for common nmap target ports
            common_scan_ports = {21, 22, 23, 25, 80, 110, 143, 443, 445, 3306, 3389, 8080}
            common_ports_hit = len(common_scan_ports & set(scanned_ports))
            
            if sequential or common_ports_hit >= 3:
                return {
                    'is_malicious': True,
                    'threat_level': 'high',
                    'threat_type': 'Port Scan',
                    'threat_description': f'Systematic port scan detected from {src_ip} (nmap-like pattern)',
                    'recommendations': [
                        f'🚨 Block IP {src_ip} immediately',
                        'Likely automated scanning tool (nmap, masscan, etc.)',
                        'Enable intrusion detection'
                    ],
                    'indicators': [
                        f'Source IP: {src_ip}',
                        f'Ports scanned: {", ".join(map(str, scanned_ports))}',
                        f'Pattern: {"Sequential" if sequential else "Common service ports"}',
                        'Tool signature: Likely nmap or similar scanner'
                    ]
                }

        return threat_info

    def _check_flood_attack(self, packet_data):
        """Detect flood attacks (DDoS)"""
        threat_info = {'is_malicious': False}

        src_ip = packet_data.get('src')
        protocol = packet_data.get('protocol')
        timestamp = packet_data.get('timestamp', datetime.now().timestamp())

        if not src_ip:
            return threat_info

        # Track connection rate
        self.connection_tracker[src_ip].append(timestamp)

        # Keep only recent connections (last 1 second)
        cutoff = timestamp - 1.0
        self.connection_tracker[src_ip] = [
            ts for ts in self.connection_tracker[src_ip] if ts > cutoff
        ]

        # Check for flood
        if len(self.connection_tracker[src_ip]) > self.FLOOD_THRESHOLD:
            return {
                'is_malicious': True,
                'threat_level': 'critical',
                'threat_type': 'DDoS/Flood Attack',
                'threat_description': f'High-rate traffic from {src_ip} - possible flood attack',
                'recommendations': [
                    f'Block IP {src_ip} immediately',
                    'Enable rate limiting',
                    'Contact ISP if sustained',
                    'Enable DDoS protection'
                ],
                'indicators': [
                    f'Source: {src_ip}',
                    f'Rate: {len(self.connection_tracker[src_ip])} packets/sec',
                    f'Protocol: {protocol}'
                ]
            }

        return threat_info

    def _check_suspicious_flags(self, packet_data):
        """Check for suspicious TCP flags"""
        threat_info = {'is_malicious': False}

        flags = packet_data.get('flags', '')
        protocol = packet_data.get('protocol', '')

        if 'TCP' not in protocol:
            return threat_info

        # XMAS scan: FIN, PSH, URG
        if all(flag in flags for flag in ['FIN', 'PSH', 'URG']):
            return {
                'is_malicious': True,
                'threat_level': 'high',
                'threat_type': 'XMAS Scan',
                'threat_description': 'XMAS scan detected - advanced port scanning technique',
                'recommendations': [
                    'Block source IP',
                    'Enable IDS/IPS',
                    'Review firewall configuration'
                ],
                'indicators': ['Flags: FIN+PSH+URG', 'Technique: XMAS scan']
            }

        # NULL scan: No flags set
        if flags == 'None' or not flags:
            return {
                'is_malicious': True,
                'threat_level': 'high',
                'threat_type': 'NULL Scan',
                'threat_description': 'NULL scan detected - stealth scanning technique',
                'recommendations': [
                    'Block source IP',
                    'Enable IDS/IPS'
                ],
                'indicators': ['Flags: None', 'Technique: NULL scan']
            }

        # FIN scan
        if flags == 'FIN':
            return {
                'is_malicious': True,
                'threat_level': 'medium',
                'threat_type': 'FIN Scan',
                'threat_description': 'FIN scan detected - stealth port scanning',
                'recommendations': [
                    'Monitor source IP',
                    'Enable logging'
                ],
                'indicators': ['Flags: FIN only', 'Technique: FIN scan']
            }

        return threat_info

    def _check_unusual_packet_size(self, packet_data):
        """Check for unusual packet sizes"""
        threat_info = {'is_malicious': False}

        length = packet_data.get('length', 0)
        protocol = packet_data.get('protocol', '')

        # Very large packets (potential buffer overflow attempt)
        if length > 65000:
            return {
                'is_malicious': True,
                'threat_level': 'medium',
                'threat_type': 'Suspicious Packet Size',
                'threat_description': 'Unusually large packet detected - possible buffer overflow attempt',
                'recommendations': [
                    'Investigate source',
                    'Check for vulnerabilities',
                    'Monitor system behavior'
                ],
                'indicators': [f'Size: {length} bytes', 'Anomaly: Oversized packet']
            }

        # Very small packets with data (potential covert channel)
        if length < 20 and protocol in ['TCP', 'UDP']:
            # Could be covert channel
            pass

        return threat_info

    def _check_suspicious_destination(self, packet_data):
        """Check for connections to suspicious destinations"""
        threat_info = {'is_malicious': False}

        dst_ip = packet_data.get('dst')
        direction = packet_data.get('direction')

        if not dst_ip or direction != 'outgoing':
            return threat_info

        # Check for connections to private IPs from outside (IP spoofing)
        if direction == 'incoming':
            first_octet = int(dst_ip.split('.')[0]) if '.' in dst_ip else 0
            if first_octet in [10, 172, 192]:
                # Private IP range
                pass

        return threat_info

    def _check_backdoor_communication(self, packet_data):
        """Detect potential backdoor communication patterns"""
        threat_info = {'is_malicious': False}

        protocol = packet_data.get('protocol', '')
        dst_port = packet_data.get('dst_port')
        src_port = packet_data.get('src_port')
        length = packet_data.get('length', 0)

        # Check for common backdoor patterns
        # Regular small packets to same destination (heartbeat/beacon)
        # This would require more sophisticated tracking

        # Check for non-standard high ports
        if dst_port and dst_port > 49152:
            # Dynamic/private port range - could be legitimate or backdoor
            pass

        return threat_info

    def _check_data_exfiltration(self, packet_data):
        """Detect potential data exfiltration"""
        threat_info = {'is_malicious': False}

        direction = packet_data.get('direction')
        length = packet_data.get('length', 0)
        protocol = packet_data.get('protocol', '')

        # Large outgoing transfers (potential data theft)
        if direction == 'outgoing' and length > 10000:
            # Track cumulative data transfer
            # In real implementation, track over time
            pass

        return threat_info
    
    def _check_tracking_domains(self, packet_data):
        """Check for tracking and analytics domains using privacy engine"""
        threat_info = {'is_malicious': False}
        
        # Extract domain from packet data
        dst = packet_data.get('dst', '')
        info = packet_data.get('info', '')
        
        # Try to extract domain from DNS queries or HTTP requests
        domain = None
        
        # Check if it's a DNS query
        if 'DNS' in packet_data.get('protocol', ''):
            # Extract domain from DNS query
            if 'Query' in info:
                parts = info.split()
                for i, part in enumerate(parts):
                    if part == 'Query' and i + 1 < len(parts):
                        domain = parts[i + 1].strip()
                        break
        
        # Check if it's an HTTP request
        elif 'HTTP' in packet_data.get('protocol', ''):
            # Extract Host header
            if 'Host:' in info:
                parts = info.split('Host:')
                if len(parts) > 1:
                    domain = parts[1].split()[0].strip()
        
        if domain:
            should_block, reason = self.privacy_engine.should_block_domain(domain)
            if should_block:
                categories = self.privacy_engine.get_category(domain)
                return {
                    'is_malicious': True,
                    'threat_level': 'low',
                    'threat_type': 'Tracking/Analytics',
                    'threat_description': f'Tracker detected: {domain} ({", ".join(categories)})',
                    'recommendations': [
                        'Domain blocked by privacy protection',
                        'Consider using browser tracking protection',
                        'Review app permissions'
                    ],
                    'indicators': [
                        f'Domain: {domain}',
                        f'Category: {", ".join(categories)}',
                        f'Reason: {reason}'
                    ]
                }
        
        return threat_info

    def _merge_threats(self, existing, new):
        """Merge threat information, keeping highest severity"""
        if not existing['is_malicious']:
            return new

        # Threat levels in order
        levels = ['safe', 'low', 'medium', 'high', 'critical']

        existing_level = levels.index(existing.get('threat_level', 'safe'))
        new_level = levels.index(new.get('threat_level', 'safe'))

        if new_level > existing_level:
            # New threat is more severe
            return new

        # Keep existing but add indicators
        if new.get('indicators'):
            existing.setdefault('indicators', []).extend(new['indicators'])

        return existing

    def get_threat_summary(self):
        """Get summary of detected threats"""
        return {
            'tracked_ips': len(self.connection_tracker),
            'scanning_ips': len(self.port_scan_tracker),
            'failed_connections': sum(self.failed_connections.values()),
            'total_malicious': self.total_malicious,
            'malicious_incoming': self.malicious_count_incoming,
            'malicious_outgoing': self.malicious_count_outgoing
        }

    def get_malicious_counts(self):
        """Get current malicious packet counts"""
        return {
            'total': self.total_malicious,
            'incoming': self.malicious_count_incoming,
            'outgoing': self.malicious_count_outgoing
        }

    def reset_tracking(self):
        """Reset tracking data"""
        self.connection_tracker.clear()
        self.port_scan_tracker.clear()
        self.failed_connections.clear()
        self.malicious_count_incoming = 0
        self.malicious_count_outgoing = 0
        self.total_malicious = 0
