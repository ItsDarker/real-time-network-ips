"""
Privacy Dashboard - Unified dashboard for privacy protection statistics
"""

from PyQt5.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel,
                             QTableWidget, QTableWidgetItem, QPushButton,
                             QGroupBox, QGridLayout, QTextEdit, QTabWidget)
from PyQt5.QtCore import QTimer, Qt, pyqtSignal
from PyQt5.QtGui import QFont
from datetime import datetime

class PrivacyDashboard(QWidget):
    """Dashboard displaying privacy protection statistics and blocked content"""
    
    back_requested = pyqtSignal()
    
    def __init__(self, privacy_engine, dns_sinkhole, telemetry_monitor, 
                 web_protection, vpn_interceptor, parent=None):
        super().__init__(parent)
        
        self.privacy_engine = privacy_engine
        self.dns_sinkhole = dns_sinkhole
        self.telemetry_monitor = telemetry_monitor
        self.web_protection = web_protection
        self.vpn_interceptor = vpn_interceptor
        
        self.init_ui()
        
        # Update timer
        self.update_timer = QTimer()
        self.update_timer.timeout.connect(self.update_statistics)
        self.update_timer.start(1000)  # Update every second
    
    def init_ui(self):
        """Initialize the user interface"""
        layout = QVBoxLayout()
        
        # Title
        title = QLabel("Privacy Protection Dashboard")
        title_font = QFont()
        title_font.setPointSize(16)
        title_font.setBold(True)
        title.setFont(title_font)
        title.setAlignment(Qt.AlignCenter)
        layout.addWidget(title)
        
        # Statistics overview
        stats_group = self.create_statistics_group()
        layout.addWidget(stats_group)
        
        # Tabs for detailed information
        tabs = QTabWidget()
        tabs.addTab(self.create_blocked_domains_tab(), "Blocked Domains")
        tabs.addTab(self.create_apps_tab(), "Monitored Apps")
        tabs.addTab(self.create_activity_log_tab(), "Activity Log")
        layout.addWidget(tabs)
        
        # Control buttons
        button_layout = QHBoxLayout()
        
        self.back_button = QPushButton("Back")
        self.back_button.clicked.connect(self.back_requested.emit)
        button_layout.addWidget(self.back_button)
        
        self.reset_stats_button = QPushButton("Reset Statistics")
        self.reset_stats_button.clicked.connect(self.reset_statistics)
        button_layout.addWidget(self.reset_stats_button)
        
        self.update_blocklists_button = QPushButton("Update Blocklists")
        self.update_blocklists_button.clicked.connect(self.update_blocklists)
        button_layout.addWidget(self.update_blocklists_button)
        
        button_layout.addStretch()
        layout.addLayout(button_layout)
        
        self.setLayout(layout)
    
    def create_statistics_group(self):
        """Create statistics overview group"""
        group = QGroupBox("Protection Statistics")
        layout = QGridLayout()
        
        # Create stat labels
        self.stat_labels = {}
        
        stats = [
            ("Trackers Blocked", "trackers_blocked"),
            ("Domains Flagged", "domains_flagged"),
            ("GPC Signals Sent", "gpc_signals_sent"),
            ("Cookie Banners Suppressed", "cookie_banners_suppressed"),
            ("Fingerprinting Blocked", "fingerprint_attempts_blocked"),
            ("Telemetry Blocked", "telemetry_connections_blocked"),
            ("DNS Queries Blocked", "dns_queries_blocked"),
            ("Apps Monitored", "apps_monitored"),
        ]
        
        row = 0
        col = 0
        for stat_name, stat_key in stats:
            label = QLabel(f"{stat_name}:")
            label.setAlignment(Qt.AlignRight)
            layout.addWidget(label, row, col * 2)
            
            value_label = QLabel("0")
            value_label.setAlignment(Qt.AlignLeft)
            value_font = QFont()
            value_font.setBold(True)
            value_label.setFont(value_font)
            layout.addWidget(value_label, row, col * 2 + 1)
            
            self.stat_labels[stat_key] = value_label
            
            row += 1
            if row >= 4:
                row = 0
                col += 1
        
        group.setLayout(layout)
        return group
    
    def create_blocked_domains_tab(self):
        """Create blocked domains tab"""
        widget = QWidget()
        layout = QVBoxLayout()
        
        label = QLabel("Recently Blocked Domains:")
        layout.addWidget(label)
        
        self.blocked_domains_table = QTableWidget()
        self.blocked_domains_table.setColumnCount(4)
        self.blocked_domains_table.setHorizontalHeaderLabels([
            "Domain", "Category", "Blocked Count", "Last Blocked"
        ])
        self.blocked_domains_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.blocked_domains_table)
        
        widget.setLayout(layout)
        return widget
    
    def create_apps_tab(self):
        """Create monitored apps tab"""
        widget = QWidget()
        layout = QVBoxLayout()
        
        label = QLabel("Apps with Suspicious Activity:")
        layout.addWidget(label)
        
        self.apps_table = QTableWidget()
        self.apps_table.setColumnCount(4)
        self.apps_table.setHorizontalHeaderLabels([
            "Process Name", "PID", "Connections", "Status"
        ])
        self.apps_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.apps_table)
        
        widget.setLayout(layout)
        return widget
    
    def create_activity_log_tab(self):
        """Create activity log tab"""
        widget = QWidget()
        layout = QVBoxLayout()
        
        label = QLabel("Privacy Protection Activity Log:")
        layout.addWidget(label)
        
        self.activity_log = QTextEdit()
        self.activity_log.setReadOnly(True)
        layout.addWidget(self.activity_log)
        
        clear_button = QPushButton("Clear Log")
        clear_button.clicked.connect(self.activity_log.clear)
        layout.addWidget(clear_button)
        
        widget.setLayout(layout)
        return widget
    
    def update_statistics(self):
        """Update all statistics displays"""
        try:
            # Get stats from all modules
            privacy_stats = self.privacy_engine.get_stats()
            dns_stats = self.dns_sinkhole.get_stats()
            telemetry_stats = self.telemetry_monitor.get_stats()
            web_stats = self.web_protection.get_stats()
            
            # Update stat labels
            self.stat_labels['trackers_blocked'].setText(
                str(privacy_stats.get('trackers_blocked', 0))
            )
            self.stat_labels['domains_flagged'].setText(
                str(len(self.privacy_engine.blocked_domains))
            )
            self.stat_labels['gpc_signals_sent'].setText(
                str(privacy_stats.get('gpc_signals_sent', 0))
            )
            self.stat_labels['cookie_banners_suppressed'].setText(
                str(privacy_stats.get('cookie_banners_suppressed', 0))
            )
            self.stat_labels['fingerprint_attempts_blocked'].setText(
                str(privacy_stats.get('fingerprint_attempts_blocked', 0))
            )
            self.stat_labels['telemetry_connections_blocked'].setText(
                str(telemetry_stats.get('suspicious_connections_detected', 0))
            )
            self.stat_labels['dns_queries_blocked'].setText(
                str(dns_stats.get('queries_blocked', 0))
            )
            self.stat_labels['apps_monitored'].setText(
                str(telemetry_stats.get('processes_monitored', 0))
            )
            
            # Update apps table
            self.update_apps_table()
            
        except Exception as e:
            print(f"Error updating statistics: {e}")
    
    def update_apps_table(self):
        """Update the apps table with ALL monitored processes"""
        try:
            # Get all monitored processes, not just suspicious ones
            all_monitored = {}
            for pid, connections in self.telemetry_monitor.process_connections.items():
                if connections:
                    conn_info = connections[-1]
                    all_monitored[pid] = {
                        'pid': pid,
                        'process_name': conn_info.get('process_name', 'Unknown'),
                        'connection_count': len(connections),
                        'suspicious': pid in self.telemetry_monitor.suspicious_processes
                    }
            
            all_processes = list(all_monitored.values())
            self.apps_table.setRowCount(len(all_processes))
            
            for row, process_info in enumerate(all_processes):
                self.apps_table.setItem(row, 0, QTableWidgetItem(
                    process_info.get('process_name', 'Unknown')
                ))
                self.apps_table.setItem(row, 1, QTableWidgetItem(
                    str(process_info.get('pid', ''))
                ))
                self.apps_table.setItem(row, 2, QTableWidgetItem(
                    str(process_info.get('connection_count', 0))
                ))
                
                status = "Suspicious" if process_info.get('suspicious', False) else "Monitoring"
                self.apps_table.setItem(row, 3, QTableWidgetItem(status))
            
        except Exception as e:
            print(f"Error updating apps table: {e}")
    
    def log_activity(self, message):
        """Add message to activity log"""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.activity_log.append(f"[{timestamp}] {message}")
    
    def reset_statistics(self):
        """Reset all statistics"""
        self.privacy_engine.reset_stats()
        self.log_activity("Statistics reset")
    
    def update_blocklists(self):
        """Update tracker blocklists"""
        self.log_activity("Updating blocklists...")
        self.privacy_engine.update_blocklists_if_needed()
        self.log_activity("Blocklists updated successfully")
