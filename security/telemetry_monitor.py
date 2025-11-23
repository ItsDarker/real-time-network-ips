"""
Telemetry Monitor - Extended port scanner to identify and block suspicious telemetry
Monitors outbound connections from apps and system services
"""

import threading
import time
from collections import defaultdict
from datetime import datetime, timedelta
import psutil
import socket

class TelemetryMonitor:
    """Monitor and block suspicious telemetry from applications"""
    
    def __init__(self, privacy_engine):
        self.privacy_engine = privacy_engine
        self.running = False
        self.monitor_thread = None
        
        # Track connections per process
        self.process_connections = defaultdict(list)
        self.suspicious_processes = set()
        
        # Telemetry detection thresholds
        self.max_connections_per_minute = 50
        self.suspicious_ports = [80, 443, 8080, 8443]
        
        # Known telemetry domains/IPs (common patterns)
        self.telemetry_patterns = [
            'telemetry',
            'analytics',
            'tracking',
            'metrics',
            'crash',
            'reporter',
            'feedback',
            'diagnostic',
            'vortex.data.microsoft.com',
            'watson.telemetry.microsoft.com',
            'google-analytics.com',
            'app-measurement.com'
        ]
        
        # Statistics
        self.stats = {
            'processes_monitored': 0,
            'suspicious_connections_detected': 0,
            'telemetry_blocked': 0,
            'apps_flagged': set()
        }
        
    def start(self):
        """Start telemetry monitoring"""
        if self.running:
            return
        
        self.running = True
        self.monitor_thread = threading.Thread(
            target=self._monitor_loop,
            daemon=True
        )
        self.monitor_thread.start()
        print("Telemetry Monitor started")
    
    def stop(self):
        """Stop telemetry monitoring"""
        if not self.running:
            return
        
        self.running = False
        if self.monitor_thread:
            self.monitor_thread.join(timeout=5)
        print("Telemetry Monitor stopped")
    
    def _monitor_loop(self):
        """Main monitoring loop"""
        while self.running:
            try:
                self._scan_active_connections()
                self._analyze_connection_patterns()
                time.sleep(5)  # Check every 5 seconds
                
            except Exception as e:
                if self.running:
                    print(f"Error in telemetry monitor: {e}")
                time.sleep(5)
    
    def _scan_active_connections(self):
        """Scan all active network connections"""
        try:
            # Get all network connections
            connections = psutil.net_connections(kind='inet')
            
            current_time = datetime.now()
            processes_seen = set()
            
            for conn in connections:
                try:
                    # Only monitor established outbound connections
                    if conn.status != 'ESTABLISHED':
                        continue
                    
                    if not conn.raddr:
                        continue
                    
                    # Get process information
                    if conn.pid:
                        try:
                            process = psutil.Process(conn.pid)
                            process_name = process.name()
                            process_exe = process.exe()
                            processes_seen.add(conn.pid)
                        except (psutil.NoSuchProcess, psutil.AccessDenied):
                            continue
                    else:
                        continue
                    
                    # Record connection
                    connection_info = {
                        'timestamp': current_time,
                        'remote_ip': conn.raddr.ip,
                        'remote_port': conn.raddr.port,
                        'local_port': conn.laddr.port,
                        'process_name': process_name,
                        'process_exe': process_exe,
                        'pid': conn.pid
                    }
                    
                    self.process_connections[conn.pid].append(connection_info)
                    
                    # Check if connection is to a telemetry domain
                    if self._is_telemetry_connection(connection_info):
                        self._handle_telemetry_connection(connection_info)
                    
                except Exception as e:
                    continue
            
            self.stats['processes_monitored'] = len(processes_seen)
            
            # Clean old connection records (keep last hour)
            self._cleanup_old_connections()
            
        except Exception as e:
            print(f"Error scanning connections: {e}")
    
    def _is_telemetry_connection(self, conn_info):
        """Check if connection is to a known telemetry endpoint"""
        try:
            # Try to resolve IP to hostname
            try:
                hostname = socket.gethostbyaddr(conn_info['remote_ip'])[0]
            except:
                hostname = conn_info['remote_ip']
            
            hostname_lower = hostname.lower()
            
            # Check against telemetry patterns
            for pattern in self.telemetry_patterns:
                if pattern in hostname_lower:
                    return True
            
            # Check against privacy engine blocklist
            should_block, _ = self.privacy_engine.should_block_domain(hostname)
            if should_block:
                return True
            
            return False
            
        except Exception as e:
            return False
    
    def _handle_telemetry_connection(self, conn_info):
        """Handle detected telemetry connection"""
        try:
            process_name = conn_info['process_name']
            remote_ip = conn_info['remote_ip']
            
            print(f"Telemetry detected: {process_name} -> {remote_ip}")
            
            # Mark process as suspicious
            self.suspicious_processes.add(conn_info['pid'])
            self.stats['apps_flagged'].add(process_name)
            self.stats['suspicious_connections_detected'] += 1
            
            # Optionally block the connection (requires firewall integration)
            # This would be handled by the threat_blocker module
            
        except Exception as e:
            print(f"Error handling telemetry connection: {e}")
    
    def _analyze_connection_patterns(self):
        """Analyze connection patterns for suspicious behavior"""
        try:
            current_time = datetime.now()
            one_minute_ago = current_time - timedelta(minutes=1)
            
            for pid, connections in self.process_connections.items():
                # Count connections in last minute
                recent_connections = [
                    conn for conn in connections
                    if conn['timestamp'] > one_minute_ago
                ]
                
                if len(recent_connections) > self.max_connections_per_minute:
                    # Excessive connections detected
                    if connections:
                        process_name = connections[0]['process_name']
                        print(f"Excessive connections from {process_name}: {len(recent_connections)}/min")
                        
                        self.suspicious_processes.add(pid)
                        self.stats['apps_flagged'].add(process_name)
                        
        except Exception as e:
            print(f"Error analyzing patterns: {e}")
    
    def _cleanup_old_connections(self):
        """Remove old connection records"""
        try:
            current_time = datetime.now()
            one_hour_ago = current_time - timedelta(hours=1)
            
            for pid in list(self.process_connections.keys()):
                # Filter out old connections
                self.process_connections[pid] = [
                    conn for conn in self.process_connections[pid]
                    if conn['timestamp'] > one_hour_ago
                ]
                
                # Remove empty entries
                if not self.process_connections[pid]:
                    del self.process_connections[pid]
                    
        except Exception as e:
            print(f"Error cleaning up connections: {e}")
    
    def get_suspicious_processes(self):
        """Get list of processes with suspicious activity"""
        result = []
        
        for pid in self.suspicious_processes:
            if pid in self.process_connections and self.process_connections[pid]:
                conn_info = self.process_connections[pid][0]
                result.append({
                    'pid': pid,
                    'process_name': conn_info['process_name'],
                    'process_exe': conn_info['process_exe'],
                    'connection_count': len(self.process_connections[pid])
                })
        
        return result
    
    def get_process_connections(self, pid):
        """Get all connections for a specific process"""
        return self.process_connections.get(pid, [])
    
    def get_stats(self):
        """Get telemetry monitoring statistics"""
        return {
            'processes_monitored': self.stats['processes_monitored'],
            'suspicious_connections_detected': self.stats['suspicious_connections_detected'],
            'telemetry_blocked': self.stats['telemetry_blocked'],
            'apps_flagged': list(self.stats['apps_flagged'])
        }
