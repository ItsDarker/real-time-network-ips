"""
Port Scanner - Comprehensive port and service detection with backdoor analysis
"""

import socket
import psutil
import subprocess
import re
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from utils.geolocation import GeoLocator


class PortScanner:
    """Comprehensive port scanner with service detection and backdoor analysis"""

    def __init__(self):
        self.geo_locator = GeoLocator()
        self.open_ports = []
        self.scan_results = []

        # Known legitimate services
        self.legitimate_services = {
            22: ['sshd', 'ssh'],
            80: ['httpd', 'apache2', 'nginx', 'lighttpd'],
            443: ['httpd', 'apache2', 'nginx', 'lighttpd'],
            53: ['named', 'dnsmasq', 'systemd-resolved'],
            25: ['postfix', 'sendmail', 'exim'],
            3306: ['mysqld', 'mariadb'],
            5432: ['postgres', 'postgresql'],
            6379: ['redis-server'],
            27017: ['mongod'],
            8080: ['java', 'python', 'node'],
            3389: ['xrdp', 'freerdp'],
        }

        # Known backdoor ports and signatures
        self.backdoor_ports = {
            31337: "Back Orifice",
            12345: "NetBus",
            27374: "SubSeven",
            6667: "IRC Bot",
            6666: "IRC Bot",
            1337: "Elite/Backdoor",
            2222: "SSH Backdoor",
            4444: "Metasploit/Backdoor",
            5555: "Android Debug/Backdoor",
            7777: "Backdoor",
            8888: "Backdoor",
            9999: "Backdoor",
            10000: "Webmin/Backdoor",
        }

    def scan_device(self, start_port=1, end_port=65535, quick_scan=False, callback=None):
        """
        Scan all ports on the local device

        Args:
            start_port (int): Starting port number
            end_port (int): Ending port number
            quick_scan (bool): If True, scan only common ports
            callback (function): Progress callback function

        Returns:
            list: List of scan results
        """
        if quick_scan:
            # Common ports for quick scan
            ports_to_scan = [
                21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
                993, 995, 1337, 2222, 3306, 3389, 4444, 5432, 5555,
                5900, 6379, 6666, 6667, 7777, 8080, 8443, 8888, 9999,
                10000, 12345, 27017, 27374, 31337
            ]
        else:
            ports_to_scan = range(start_port, end_port + 1)

        self.scan_results = []
        total_ports = len(list(ports_to_scan)) if isinstance(ports_to_scan, range) else len(ports_to_scan)
        scanned = 0

        # Use threading for faster scanning
        with ThreadPoolExecutor(max_workers=100) as executor:
            future_to_port = {
                executor.submit(self._scan_port, port): port
                for port in ports_to_scan
            }

            for future in as_completed(future_to_port):
                port = future_to_port[future]
                try:
                    result = future.result()
                    if result:
                        self.scan_results.append(result)
                except Exception as e:
                    pass

                scanned += 1
                if callback:
                    callback(scanned, total_ports)

        # Sort by port number
        self.scan_results.sort(key=lambda x: x['port'])
        return self.scan_results

    def _scan_port(self, port):
        """
        Scan a single port

        Args:
            port (int): Port number to scan

        Returns:
            dict: Port information if open, None if closed
        """
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.5)

        try:
            result = sock.connect_ex(('127.0.0.1', port))
            if result == 0:
                # Port is open
                service_info = self._get_service_info(port)
                process_info = self._get_process_by_port(port)
                threat_analysis = self._analyze_port_threat(port, process_info)
                connections = self._get_active_connections(port)

                return {
                    'port': port,
                    'state': 'open',
                    'service': service_info['name'],
                    'version': service_info['version'],
                    'process': process_info,
                    'threat_level': threat_analysis['threat_level'],
                    'threat_type': threat_analysis['threat_type'],
                    'is_backdoor': threat_analysis['is_backdoor'],
                    'is_legitimate': threat_analysis['is_legitimate'],
                    'recommendations': threat_analysis['recommendations'],
                    'connections': connections,
                    'scan_time': datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                }
        except:
            pass
        finally:
            sock.close()

        return None

    def _get_service_info(self, port):
        """Get service information for a port"""
        try:
            service_name = socket.getservbyport(port)
        except:
            service_name = "unknown"

        # Try to get version through banner grabbing
        version = self._grab_banner(port)

        return {
            'name': service_name,
            'version': version
        }

    def _grab_banner(self, port):
        """Attempt to grab service banner for version detection"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            sock.connect(('127.0.0.1', port))

            # Send HTTP request for web services
            if port in [80, 8080, 8443]:
                sock.send(b'HEAD / HTTP/1.0\r\n\r\n')

            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()

            # Extract version info
            if banner:
                return banner[:100]  # First 100 chars
        except:
            pass

        return "Unknown"

    def _get_process_by_port(self, port):
        """Get process information using a specific port"""
        try:
            for conn in psutil.net_connections(kind='inet'):
                if conn.laddr.port == port and conn.status == 'LISTEN':
                    try:
                        process = psutil.Process(conn.pid)
                        return {
                            'pid': conn.pid,
                            'name': process.name(),
                            'exe': process.exe(),
                            'cmdline': ' '.join(process.cmdline()),
                            'username': process.username(),
                            'create_time': datetime.fromtimestamp(process.create_time()).strftime("%Y-%m-%d %H:%M:%S")
                        }
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        return {
                            'pid': conn.pid,
                            'name': 'Unknown',
                            'exe': 'N/A',
                            'cmdline': 'N/A',
                            'username': 'N/A',
                            'create_time': 'N/A'
                        }
        except:
            pass

        return None

    def _analyze_port_threat(self, port, process_info):
        """Analyze if a port represents a threat"""
        threat_info = {
            'threat_level': 'safe',
            'threat_type': 'None',
            'is_backdoor': False,
            'is_legitimate': True,
            'recommendations': []
        }

        # Check if it's a known backdoor port
        if port in self.backdoor_ports:
            threat_info['is_backdoor'] = True
            threat_info['threat_level'] = 'critical'
            threat_info['threat_type'] = f'Known Backdoor: {self.backdoor_ports[port]}'
            threat_info['is_legitimate'] = False
            threat_info['recommendations'] = [
                'Close this port immediately',
                'Scan system for malware',
                'Check process and terminate if malicious',
                'Review system logs',
                'Change all passwords'
            ]
            return threat_info

        # Check if process is legitimate for this port
        if process_info and port in self.legitimate_services:
            process_name = process_info['name'].lower()
            legitimate = any(leg_name in process_name for leg_name in self.legitimate_services[port])

            if not legitimate:
                threat_info['threat_level'] = 'high'
                threat_info['threat_type'] = 'Suspicious Process'
                threat_info['is_legitimate'] = False
                threat_info['recommendations'] = [
                    f'Unexpected process "{process_info["name"]}" on port {port}',
                    'Verify if this is legitimate for your system',
                    'Consider closing if not needed',
                    'Scan for malware'
                ]
                return threat_info

        # Check for risky ports that shouldn't be exposed
        risky_ports = {
            23: 'Telnet - Unencrypted, should be disabled',
            21: 'FTP - Unencrypted, use SFTP instead',
            445: 'SMB - Risky if exposed to internet',
            135: 'RPC - Should not be exposed',
            139: 'NetBIOS - Should not be exposed',
            3389: 'RDP - Ensure strong authentication',
        }

        if port in risky_ports:
            threat_info['threat_level'] = 'medium'
            threat_info['threat_type'] = 'Risky Service'
            threat_info['recommendations'] = [
                risky_ports[port],
                'Consider disabling if not needed',
                'Ensure firewall rules are in place',
                'Use VPN for remote access'
            ]

        return threat_info

    def _get_active_connections(self, port):
        """Get active connections for a specific port"""
        connections = []

        try:
            for conn in psutil.net_connections(kind='inet'):
                if conn.laddr.port == port:
                    conn_info = {
                        'local_addr': f"{conn.laddr.ip}:{conn.laddr.port}",
                        'remote_addr': 'N/A',
                        'remote_ip': None,
                        'status': conn.status,
                        'geo_location': None
                    }

                    if conn.raddr:
                        remote_ip = conn.raddr.ip
                        conn_info['remote_addr'] = f"{remote_ip}:{conn.raddr.port}"
                        conn_info['remote_ip'] = remote_ip

                        # Get geolocation for remote IP
                        if self._is_public_ip(remote_ip):
                            conn_info['geo_location'] = self.geo_locator.get_location(remote_ip)

                    connections.append(conn_info)
        except:
            pass

        return connections

    def _is_public_ip(self, ip):
        """Check if IP is public"""
        try:
            parts = ip.split('.')
            if len(parts) != 4:
                return False

            first = int(parts[0])
            second = int(parts[1])

            # Private ranges
            if first == 10:
                return False
            if first == 172 and 16 <= second <= 31:
                return False
            if first == 192 and second == 168:
                return False
            if first == 127:
                return False
            if first == 169 and second == 254:
                return False

            return True
        except:
            return False

    def close_port(self, port):
        """
        Close a port by killing the process using it

        Args:
            port (int): Port number to close

        Returns:
            dict: Result of the operation
        """
        try:
            process_info = self._get_process_by_port(port)

            if not process_info:
                return {
                    'success': False,
                    'message': f'No process found listening on port {port}'
                }

            pid = process_info['pid']
            process_name = process_info['name']

            # Kill the process
            try:
                process = psutil.Process(pid)
                process.terminate()
                process.wait(timeout=3)

                return {
                    'success': True,
                    'message': f'Successfully closed port {port} (killed {process_name}, PID: {pid})'
                }
            except psutil.TimeoutExpired:
                # Force kill if terminate doesn't work
                process.kill()
                return {
                    'success': True,
                    'message': f'Force killed process on port {port} ({process_name}, PID: {pid})'
                }
        except Exception as e:
            return {
                'success': False,
                'message': f'Failed to close port {port}: {str(e)}'
            }

    def analyze_backdoor_activity(self, port_info):
        """
        Analyze backdoor activity and extract attacker information

        Args:
            port_info (dict): Port scan result

        Returns:
            dict: Backdoor analysis with attacker info
        """
        analysis = {
            'is_backdoor': port_info['is_backdoor'],
            'malicious_activities': [],
            'data_exfiltration': [],
            'attacker_info': [],
            'compromised_data': []
        }

        if not port_info['is_backdoor'] and port_info['threat_level'] not in ['high', 'critical']:
            return analysis

        # Analyze connections for attacker info
        for conn in port_info['connections']:
            if conn['remote_ip'] and self._is_public_ip(conn['remote_ip']):
                attacker_data = {
                    'ip': conn['remote_ip'],
                    'connection': conn['remote_addr'],
                    'status': conn['status'],
                    'location': conn['geo_location'],
                    'first_seen': datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                }

                # Check if connection is established (active backdoor)
                if conn['status'] == 'ESTABLISHED':
                    attacker_data['active'] = True
                    analysis['malicious_activities'].append(
                        f"Active connection to {conn['remote_ip']}"
                    )
                else:
                    attacker_data['active'] = False

                analysis['attacker_info'].append(attacker_data)

        # Analyze process for data exfiltration signs
        if port_info['process']:
            proc_info = port_info['process']

            # Check command line for suspicious patterns
            cmdline = proc_info.get('cmdline', '').lower()
            suspicious_patterns = [
                'nc ', 'netcat', 'wget', 'curl', '/dev/tcp',
                'base64', 'eval', 'exec', 'reverse', 'shell'
            ]

            for pattern in suspicious_patterns:
                if pattern in cmdline:
                    analysis['malicious_activities'].append(
                        f"Suspicious command pattern detected: {pattern}"
                    )

            # Check for data exfiltration
            if any(word in cmdline for word in ['upload', 'send', 'post', 'exfil']):
                analysis['data_exfiltration'].append(
                    "Potential data exfiltration detected in process command"
                )

        # Analyze what data could be compromised
        if port_info['is_backdoor']:
            analysis['compromised_data'] = [
                "System access - Full shell access possible",
                "File system - Attacker may read/write files",
                "Network traffic - May intercept communications",
                "Credentials - May capture passwords and keys",
                "Personal data - Access to user files and documents"
            ]

        return analysis
