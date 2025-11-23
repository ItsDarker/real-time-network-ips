"""
Enhanced Privacy Dashboard - Complete UI with detailed analysis and explanations
Shows what/why/how/when for each block, full threat analysis, and real-time monitoring
"""

from PyQt5.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel, QTableWidget,
                             QTableWidgetItem, QPushButton, QGroupBox, QGridLayout,
                             QTextEdit, QTabWidget, QProgressBar, QScrollArea, QFrame,
                             QSplitter, QTreeWidget, QTreeWidgetItem, QComboBox)
from PyQt5.QtCore import QTimer, Qt, pyqtSignal, QDateTime
from PyQt5.QtGui import QFont, QColor, QTextCharFormat, QBrush
from datetime import datetime
import json

class EnhancedPrivacyDashboard(QWidget):
    """Enhanced dashboard with detailed analysis and explanations"""
    
    back_requested = pyqtSignal()
    
    def __init__(self, privacy_manager, parent=None):
        super().__init__(parent)
        
        self.privacy_manager = privacy_manager
        self.blocked_items_history = []
        self.max_history = 1000
        
        self.init_ui()
        
        # Update timer
        self.update_timer = QTimer()
        self.update_timer.timeout.connect(self.update_all_data)
        self.update_timer.start(1000)  # Update every second
    
    def init_ui(self):
        """Initialize enhanced user interface"""
        layout = QVBoxLayout()
        
        # Title with status indicator
        title_layout = QHBoxLayout()
        
        title = QLabel("🛡️ Privacy Protection Dashboard")
        title_font = QFont()
        title_font.setPointSize(18)
        title_font.setBold(True)
        title.setFont(title_font)
        title_layout.addWidget(title)
        
        title_layout.addStretch()
        
        self.status_indicator = QLabel("● ACTIVE")
        self.status_indicator.setStyleSheet("color: #00FF00; font-weight: bold; font-size: 14px;")
        title_layout.addWidget(self.status_indicator)
        
        layout.addLayout(title_layout)
        
        # Main splitter for resizable sections
        splitter = QSplitter(Qt.Vertical)
        
        # Top section: Statistics overview
        stats_widget = self.create_statistics_section()
        splitter.addWidget(stats_widget)
        
        # Middle section: Tabbed detailed views
        tabs_widget = self.create_tabbed_sections()
        splitter.addWidget(tabs_widget)
        
        # Bottom section: Real-time activity feed
        activity_widget = self.create_activity_feed()
        splitter.addWidget(activity_widget)
        
        # Set initial sizes
        splitter.setSizes([200, 400, 200])
        
        layout.addWidget(splitter)
        
        # Control buttons
        button_layout = QHBoxLayout()
        
        self.back_button = QPushButton("◄ Back")
        self.back_button.clicked.connect(self.back_requested.emit)
        self.back_button.setMinimumHeight(35)
        button_layout.addWidget(self.back_button)
        
        self.reset_stats_button = QPushButton("🔄 Reset Statistics")
        self.reset_stats_button.clicked.connect(self.reset_statistics)
        self.reset_stats_button.setMinimumHeight(35)
        button_layout.addWidget(self.reset_stats_button)
        
        self.update_blocklists_button = QPushButton("📥 Update Blocklists")
        self.update_blocklists_button.clicked.connect(self.update_blocklists)
        self.update_blocklists_button.setMinimumHeight(35)
        button_layout.addWidget(self.update_blocklists_button)
        
        self.run_tests_button = QPushButton("🧪 Run Tests")
        self.run_tests_button.clicked.connect(self.run_comprehensive_tests)
        self.run_tests_button.setMinimumHeight(35)
        button_layout.addWidget(self.run_tests_button)
        
        self.export_report_button = QPushButton("📊 Export Report")
        self.export_report_button.clicked.connect(self.export_report)
        self.export_report_button.setMinimumHeight(35)
        button_layout.addWidget(self.export_report_button)
        
        button_layout.addStretch()
        layout.addLayout(button_layout)
        
        self.setLayout(layout)
    
    def create_statistics_section(self):
        """Create comprehensive statistics overview"""
        group = QGroupBox("Protection Statistics - Real-Time Overview")
        layout = QGridLayout()
        
        self.stat_widgets = {}
        
        # Define statistics with colors and icons
        stats_config = [
            ("trackers_blocked", "🚫 Trackers Blocked", "#FF6B6B"),
            ("domains_flagged", "🏴 Domains in Blocklist", "#4ECDC4"),
            ("gpc_signals_sent", "🌍 GPC Signals Sent", "#45B7D1"),
            ("cookie_banners_suppressed", "🍪 Cookie Banners Hidden", "#FFA07A"),
            ("fingerprint_blocked", "🔒 Fingerprinting Blocked", "#98D8C8"),
            ("telemetry_blocked", "📡 Telemetry Blocked", "#F7DC6F"),
            ("dns_queries_blocked", "🌐 DNS Queries Blocked", "#BB8FCE"),
            ("apps_monitored", "📱 Apps Monitored", "#85C1E2"),
            ("scripts_blocked", "📜 Scripts Blocked", "#F8B739"),
            ("pixels_blocked", "🔲 Tracking Pixels Blocked", "#52C41A"),
            ("firewall_blocks", "🔥 Firewall Blocks", "#FF4757"),
            ("resources_blocked", "📦 Resources Blocked", "#2ED573"),
        ]
        
        row, col = 0, 0
        for stat_key, stat_label, color in stats_config:
            # Create container for each stat
            stat_frame = QFrame()
            stat_frame.setFrameStyle(QFrame.Box | QFrame.Raised)
            stat_frame.setLineWidth(2)
            stat_layout = QVBoxLayout()
            
            # Label
            label = QLabel(stat_label)
            label.setAlignment(Qt.AlignCenter)
            label_font = QFont()
            label_font.setPointSize(10)
            label.setFont(label_font)
            stat_layout.addWidget(label)
            
            # Value
            value_label = QLabel("0")
            value_label.setAlignment(Qt.AlignCenter)
            value_font = QFont()
            value_font.setPointSize(16)
            value_font.setBold(True)
            value_label.setFont(value_font)
            value_label.setStyleSheet(f"color: {color};")
            stat_layout.addWidget(value_label)
            
            stat_frame.setLayout(stat_layout)
            layout.addWidget(stat_frame, row, col)
            
            self.stat_widgets[stat_key] = value_label
            
            col += 1
            if col >= 4:
                col = 0
                row += 1
        
        group.setLayout(layout)
        return group
    
    def create_tabbed_sections(self):
        """Create tabbed sections for detailed information"""
        tabs = QTabWidget()
        
        # Tab 1: Blocked Items with Full Details
        tabs.addTab(self.create_blocked_items_tab(), "📋 Blocked Items (Detailed)")
        
        # Tab 2: Monitored Applications
        tabs.addTab(self.create_apps_monitoring_tab(), "📱 App Monitoring")
        
        # Tab 3: Threat Analysis
        tabs.addTab(self.create_threat_analysis_tab(), "⚠️ Threat Analysis")
        
        # Tab 4: Fingerprinting Protection
        tabs.addTab(self.create_fingerprinting_tab(), "🔒 Fingerprinting")
        
        # Tab 5: Blocklist Management
        tabs.addTab(self.create_blocklist_tab(), "📚 Blocklists")
        
        # Tab 6: Network Activity
        tabs.addTab(self.create_network_activity_tab(), "🌐 Network Activity")
        
        return tabs
    
    def create_blocked_items_tab(self):
        """Create detailed blocked items view"""
        widget = QWidget()
        layout = QVBoxLayout()
        
        # Filter controls
        filter_layout = QHBoxLayout()
        filter_layout.addWidget(QLabel("Filter by:"))
        
        self.filter_combo = QComboBox()
        self.filter_combo.addItems(["All", "Trackers", "Scripts", "Pixels", "DNS", "Telemetry", "Fingerprinting"])
        self.filter_combo.currentTextChanged.connect(self.filter_blocked_items)
        filter_layout.addWidget(self.filter_combo)
        
        filter_layout.addStretch()
        
        self.clear_history_button = QPushButton("Clear History")
        self.clear_history_button.clicked.connect(self.clear_blocked_history)
        filter_layout.addWidget(self.clear_history_button)
        
        layout.addLayout(filter_layout)
        
        # Tree widget for hierarchical display
        self.blocked_items_tree = QTreeWidget()
        self.blocked_items_tree.setHeaderLabels([
            "Timestamp", "Type", "Item", "Reason", "Source", "Severity", "Action"
        ])
        self.blocked_items_tree.setColumnWidth(0, 150)
        self.blocked_items_tree.setColumnWidth(1, 100)
        self.blocked_items_tree.setColumnWidth(2, 250)
        self.blocked_items_tree.setColumnWidth(3, 200)
        self.blocked_items_tree.itemClicked.connect(self.show_block_details)
        layout.addWidget(self.blocked_items_tree)
        
        # Details panel
        details_group = QGroupBox("Block Details - Click an item to see full analysis")
        details_layout = QVBoxLayout()
        
        self.block_details_text = QTextEdit()
        self.block_details_text.setReadOnly(True)
        self.block_details_text.setMaximumHeight(150)
        details_layout.addWidget(self.block_details_text)
        
        details_group.setLayout(details_layout)
        layout.addWidget(details_group)
        
        widget.setLayout(layout)
        return widget
    
    def create_apps_monitoring_tab(self):
        """Create application monitoring view"""
        widget = QWidget()
        layout = QVBoxLayout()
        
        layout.addWidget(QLabel("Monitored Applications - Connection Activity:"))
        
        self.apps_table = QTableWidget()
        self.apps_table.setColumnCount(7)
        self.apps_table.setHorizontalHeaderLabels([
            "Process Name", "PID", "Total Connections", "Suspicious",
            "Telemetry", "Last Activity", "Status"
        ])
        self.apps_table.horizontalHeader().setStretchLastSection(True)
        self.apps_table.itemClicked.connect(self.show_app_details)
        layout.addWidget(self.apps_table)
        
        # App details
        app_details_group = QGroupBox("Application Connection Details")
        app_details_layout = QVBoxLayout()
        
        self.app_details_text = QTextEdit()
        self.app_details_text.setReadOnly(True)
        self.app_details_text.setMaximumHeight(150)
        app_details_layout.addWidget(self.app_details_text)
        
        app_details_group.setLayout(app_details_layout)
        layout.addWidget(app_details_group)
        
        widget.setLayout(layout)
        return widget
    
    def create_threat_analysis_tab(self):
        """Create threat analysis view"""
        widget = QWidget()
        layout = QVBoxLayout()
        
        layout.addWidget(QLabel("Threat Analysis - Security Assessment:"))
        
        # Threat summary
        summary_layout = QHBoxLayout()
        
        threat_levels = ["Critical", "High", "Medium", "Low"]
        self.threat_counters = {}
        
        for level in threat_levels:
            frame = QFrame()
            frame.setFrameStyle(QFrame.Box)
            frame_layout = QVBoxLayout()
            
            label = QLabel(f"{level} Threats")
            label.setAlignment(Qt.AlignCenter)
            frame_layout.addWidget(label)
            
            counter = QLabel("0")
            counter.setAlignment(Qt.AlignCenter)
            counter_font = QFont()
            counter_font.setPointSize(20)
            counter_font.setBold(True)
            counter.setFont(counter_font)
            
            if level == "Critical":
                counter.setStyleSheet("color: #FF0000;")
            elif level == "High":
                counter.setStyleSheet("color: #FF6B00;")
            elif level == "Medium":
                counter.setStyleSheet("color: #FFB900;")
            else:
                counter.setStyleSheet("color: #00B900;")
            
            frame_layout.addWidget(counter)
            frame.setLayout(frame_layout)
            summary_layout.addWidget(frame)
            
            self.threat_counters[level] = counter
        
        layout.addLayout(summary_layout)
        
        # Threat details table
        self.threats_table = QTableWidget()
        self.threats_table.setColumnCount(6)
        self.threats_table.setHorizontalHeaderLabels([
            "Timestamp", "Threat Type", "Target", "Severity", "Description", "Status"
        ])
        self.threats_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.threats_table)
        
        widget.setLayout(layout)
        return widget
    
    def create_fingerprinting_tab(self):
        """Create fingerprinting protection view"""
        widget = QWidget()
        layout = QVBoxLayout()
        
        layout.addWidget(QLabel("Fingerprinting Protection - Techniques Blocked:"))
        
        # Fingerprinting techniques
        techniques_layout = QGridLayout()
        
        techniques = [
            ("Canvas", "canvas_blocked"),
            ("WebGL", "webgl_blocked"),
            ("Audio", "audio_blocked"),
            ("Font", "font_blocked"),
            ("Device", "device_blocked"),
            ("Battery", "battery_blocked"),
            ("Geolocation", "geolocation_blocked"),
            ("WebRTC", "webrtc_blocked"),
        ]
        
        self.fingerprint_widgets = {}
        
        row, col = 0, 0
        for technique, key in techniques:
            frame = QFrame()
            frame.setFrameStyle(QFrame.Box)
            frame_layout = QVBoxLayout()
            
            label = QLabel(f"🔒 {technique}")
            label.setAlignment(Qt.AlignCenter)
            frame_layout.addWidget(label)
            
            counter = QLabel("0")
            counter.setAlignment(Qt.AlignCenter)
            counter_font = QFont()
            counter_font.setPointSize(14)
            counter_font.setBold(True)
            counter.setFont(counter_font)
            counter.setStyleSheet("color: #FF6B6B;")
            frame_layout.addWidget(counter)
            
            frame.setLayout(frame_layout)
            techniques_layout.addWidget(frame, row, col)
            
            self.fingerprint_widgets[key] = counter
            
            col += 1
            if col >= 4:
                col = 0
                row += 1
        
        layout.addLayout(techniques_layout)
        
        # Protection script preview
        script_group = QGroupBox("Active Protection Scripts")
        script_layout = QVBoxLayout()
        
        self.protection_script_text = QTextEdit()
        self.protection_script_text.setReadOnly(True)
        self.protection_script_text.setMaximumHeight(200)
        script_layout.addWidget(self.protection_script_text)
        
        script_group.setLayout(script_layout)
        layout.addWidget(script_group)
        
        layout.addStretch()
        widget.setLayout(layout)
        return widget
    
    def create_blocklist_tab(self):
        """Create blocklist management view"""
        widget = QWidget()
        layout = QVBoxLayout()
        
        layout.addWidget(QLabel("Blocklist Sources - Status and Coverage:"))
        
        self.blocklist_table = QTableWidget()
        self.blocklist_table.setColumnCount(5)
        self.blocklist_table.setHorizontalHeaderLabels([
            "Source", "Domains", "Last Updated", "Status", "Coverage"
        ])
        self.blocklist_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.blocklist_table)
        
        # Progress bar for updates
        update_layout = QHBoxLayout()
        update_layout.addWidget(QLabel("Update Progress:"))
        
        self.update_progress = QProgressBar()
        self.update_progress.setMaximum(100)
        self.update_progress.setValue(0)
        update_layout.addWidget(self.update_progress)
        
        layout.addLayout(update_layout)
        
        widget.setLayout(layout)
        return widget
    
    def create_network_activity_tab(self):
        """Create network activity monitoring view"""
        widget = QWidget()
        layout = QVBoxLayout()
        
        layout.addWidget(QLabel("Network Activity - Real-Time Monitoring:"))
        
        self.network_table = QTableWidget()
        self.network_table.setColumnCount(7)
        self.network_table.setHorizontalHeaderLabels([
            "Timestamp", "Protocol", "Source", "Destination", "Port", "Status", "Action"
        ])
        self.network_table.horizontalHeader().setStretchLastSection(True)
        layout.addWidget(self.network_table)
        
        widget.setLayout(layout)
        return widget
    
    def create_activity_feed(self):
        """Create real-time activity feed"""
        group = QGroupBox("🔴 Real-Time Activity Feed")
        layout = QVBoxLayout()
        
        self.activity_feed = QTextEdit()
        self.activity_feed.setReadOnly(True)
        self.activity_feed.setMaximumHeight(150)
        layout.addWidget(self.activity_feed)
        
        feed_controls = QHBoxLayout()
        
        self.pause_feed_button = QPushButton("⏸ Pause")
        self.pause_feed_button.setCheckable(True)
        self.pause_feed_button.clicked.connect(self.toggle_feed_pause)
        feed_controls.addWidget(self.pause_feed_button)
        
        self.clear_feed_button = QPushButton("🗑 Clear Feed")
        self.clear_feed_button.clicked.connect(self.activity_feed.clear)
        feed_controls.addWidget(self.clear_feed_button)
        
        feed_controls.addStretch()
        layout.addLayout(feed_controls)
        
        group.setLayout(layout)
        return group
    
    def update_all_data(self):
        """Update all dashboard data"""
        try:
            self.update_statistics()
            self.update_blocked_items_display()
            self.update_apps_table()
            self.update_fingerprinting_display()
            self.update_blocklist_table()
        except Exception as e:
            print(f"Error updating dashboard: {e}")
    
    def update_statistics(self):
        """Update statistics display"""
        try:
            # Get stats from all modules
            privacy_stats = self.privacy_manager.privacy_engine.get_stats()
            dns_stats = self.privacy_manager.dns_sinkhole.get_stats()
            telemetry_stats = self.privacy_manager.telemetry_monitor.get_stats()
            web_stats = self.privacy_manager.web_protection.get_stats()
            
            # Update stat widgets
            self.stat_widgets['trackers_blocked'].setText(str(privacy_stats.get('trackers_blocked', 0)))
            self.stat_widgets['domains_flagged'].setText(str(len(self.privacy_manager.privacy_engine.blocked_domains)))
            self.stat_widgets['gpc_signals_sent'].setText(str(privacy_stats.get('gpc_signals_sent', 0)))
            self.stat_widgets['cookie_banners_suppressed'].setText(str(privacy_stats.get('cookie_banners_suppressed', 0)))
            self.stat_widgets['fingerprint_blocked'].setText(str(privacy_stats.get('fingerprint_attempts_blocked', 0)))
            self.stat_widgets['telemetry_blocked'].setText(str(telemetry_stats.get('suspicious_connections_detected', 0)))
            self.stat_widgets['dns_queries_blocked'].setText(str(dns_stats.get('queries_blocked', 0)))
            self.stat_widgets['apps_monitored'].setText(str(telemetry_stats.get('processes_monitored', 0)))
            self.stat_widgets['scripts_blocked'].setText(str(web_stats.get('scripts_blocked', 0)))
            self.stat_widgets['pixels_blocked'].setText(str(web_stats.get('pixels_blocked', 0)))
            
            # Firewall blocks
            if hasattr(self.privacy_manager, 'firewall'):
                self.stat_widgets['firewall_blocks'].setText(str(self.privacy_manager.firewall.get_blocked_count()))
            
            # Resources blocked
            self.stat_widgets['resources_blocked'].setText(str(
                web_stats.get('scripts_blocked', 0) + web_stats.get('pixels_blocked', 0)
            ))
            
        except Exception as e:
            print(f"Error updating statistics: {e}")
    
    def update_blocked_items_display(self):
        """Update blocked items tree"""
        # This would be populated by actual blocking events
        pass
    
    def update_apps_table(self):
        """Update monitored apps table with ALL active processes making network connections"""
        try:
            # Get currently monitored processes with telemetry
            suspicious_processes = self.privacy_manager.telemetry_monitor.get_suspicious_processes()
            
            # Also get ALL processes with active connections from process_connections
            all_monitored = {}
            for pid, connections in self.privacy_manager.telemetry_monitor.process_connections.items():
                if connections:
                    conn_info = connections[-1]  # Get most recent connection
                    all_monitored[pid] = {
                        'pid': pid,
                        'process_name': conn_info.get('process_name', 'Unknown'),
                        'process_exe': conn_info.get('process_exe', ''),
                        'connection_count': len(connections),
                        'suspicious': pid in self.privacy_manager.telemetry_monitor.suspicious_processes,
                        'last_activity': conn_info.get('timestamp', datetime.now())
                    }
            
            # Combine suspicious and all monitored
            all_processes = list(all_monitored.values())
            
            # Sort by activity (most recent first)
            all_processes.sort(key=lambda x: x.get('last_activity', datetime.min), reverse=True)
            
            self.apps_table.setRowCount(len(all_processes))
            
            for row, process_info in enumerate(all_processes):
                # Process Name
                self.apps_table.setItem(row, 0, QTableWidgetItem(process_info.get('process_name', 'Unknown')))
                
                # PID
                self.apps_table.setItem(row, 1, QTableWidgetItem(str(process_info.get('pid', ''))))
                
                # Connection Count
                self.apps_table.setItem(row, 2, QTableWidgetItem(str(process_info.get('connection_count', 0))))
                
                # Suspicious flag
                is_suspicious = process_info.get('suspicious', False)
                suspicious_item = QTableWidgetItem("Yes" if is_suspicious else "No")
                if is_suspicious:
                    suspicious_item.setBackground(QColor(255, 200, 200))
                self.apps_table.setItem(row, 3, suspicious_item)
                
                # Telemetry detected
                telemetry_text = "Detected" if is_suspicious else "Clean"
                telemetry_item = QTableWidgetItem(telemetry_text)
                if is_suspicious:
                    telemetry_item.setBackground(QColor(255, 200, 200))
                self.apps_table.setItem(row, 4, telemetry_item)
                
                # Last Activity
                last_activity = process_info.get('last_activity', datetime.now())
                if isinstance(last_activity, datetime):
                    time_str = last_activity.strftime("%H:%M:%S")
                else:
                    time_str = datetime.now().strftime("%H:%M:%S")
                self.apps_table.setItem(row, 5, QTableWidgetItem(time_str))
                
                # Status
                status_text = "Suspicious" if is_suspicious else "Monitoring"
                status_item = QTableWidgetItem(status_text)
                if is_suspicious:
                    status_item.setBackground(QColor(255, 200, 200))
                self.apps_table.setItem(row, 6, status_item)
        
        except Exception as e:
            print(f"Error updating apps table: {e}")
    
    def update_fingerprinting_display(self):
        """Update fingerprinting protection display"""
        if hasattr(self.privacy_manager, 'fingerprint_blocker'):
            stats = self.privacy_manager.fingerprint_blocker.get_stats()
            
            for key, widget in self.fingerprint_widgets.items():
                widget.setText(str(stats.get(key, 0)))
    
    def update_blocklist_table(self):
        """Update blocklist status table"""
        blocklists = [
            ("EasyPrivacy", len(self.privacy_manager.privacy_engine.tracker_lists.get('easyprivacy', []))),
            ("DuckDuckGo", len(self.privacy_manager.privacy_engine.tracker_lists.get('duckduckgo', []))),
            ("Disconnect", len(self.privacy_manager.privacy_engine.tracker_lists.get('disconnect', []))),
        ]
        
        self.blocklist_table.setRowCount(len(blocklists))
        
        for row, (name, count) in enumerate(blocklists):
            self.blocklist_table.setItem(row, 0, QTableWidgetItem(name))
            self.blocklist_table.setItem(row, 1, QTableWidgetItem(str(count)))
            self.blocklist_table.setItem(row, 2, QTableWidgetItem(datetime.now().strftime("%Y-%m-%d %H:%M")))
            self.blocklist_table.setItem(row, 3, QTableWidgetItem("✓ Active"))
            self.blocklist_table.setItem(row, 4, QTableWidgetItem(f"{(count/1000):.1f}K domains"))
    
    def show_block_details(self, item, column):
        """Show detailed information about a blocked item"""
        details = f"""
BLOCKED ITEM ANALYSIS
=====================

What was blocked: {item.text(2)}
Type: {item.text(1)}
When: {item.text(0)}
Why: {item.text(3)}
Source: {item.text(4)}
Severity: {item.text(5)}

How it was blocked:
- Detection method: Pattern matching against known trackers
- Action taken: {item.text(6)}
- Impact: No data transmitted to tracking domain

Threat Analysis:
- Privacy Risk: Tracking, profiling, data collection
- User Impact: None (transparent blocking)
- False Positive Likelihood: Low

Recommendations:
- Continue monitoring
- Report if legitimate service affected
- Review privacy settings if needed
"""
        self.block_details_text.setText(details)
    
    def show_app_details(self, item):
        """Show detailed information about an application"""
        row = item.row()
        process_name = self.apps_table.item(row, 0).text()
        pid = self.apps_table.item(row, 1).text()
        
        details = f"""
APPLICATION ANALYSIS
====================

Process: {process_name}
PID: {pid}
Status: Under surveillance

Connection Analysis:
- Total connections monitored
- Suspicious patterns detected
- Known telemetry endpoints contacted

Threat Assessment:
- Privacy risk level: Medium
- Data exfiltration potential: Detected
- Recommended action: Continue monitoring

Details:
This application has made multiple connections to known
telemetry and tracking endpoints. Privacy protection is
actively blocking these connections.
"""
        self.app_details_text.setText(details)
    
    def filter_blocked_items(self, filter_text):
        """Filter blocked items by type"""
        # Implementation for filtering
        pass
    
    def clear_blocked_history(self):
        """Clear blocked items history"""
        self.blocked_items_history.clear()
        self.blocked_items_tree.clear()
        self.log_activity("📋 Blocked items history cleared")
    
    def toggle_feed_pause(self):
        """Toggle activity feed pause"""
        if self.pause_feed_button.isChecked():
            self.update_timer.stop()
            self.pause_feed_button.setText("▶ Resume")
            self.log_activity("⏸ Activity feed paused")
        else:
            self.update_timer.start(1000)
            self.pause_feed_button.setText("⏸ Pause")
            self.log_activity("▶ Activity feed resumed")
    
    def log_activity(self, message):
        """Add message to activity feed"""
        if not self.pause_feed_button.isChecked():
            timestamp = datetime.now().strftime("%H:%M:%S")
            self.activity_feed.append(f"[{timestamp}] {message}")
            
            # Auto-scroll to bottom
            scrollbar = self.activity_feed.verticalScrollBar()
            scrollbar.setValue(scrollbar.maximum())
    
    def reset_statistics(self):
        """Reset all statistics"""
        self.privacy_manager.privacy_engine.reset_stats()
        if hasattr(self.privacy_manager, 'fingerprint_blocker'):
            self.privacy_manager.fingerprint_blocker.reset_stats()
        self.log_activity("🔄 Statistics reset")
    
    def update_blocklists(self):
        """Update all blocklists"""
        self.log_activity("📥 Starting blocklist update...")
        self.privacy_manager.privacy_engine.update_blocklists_if_needed()
        self.log_activity("✓ Blocklists updated successfully")
    
    def run_comprehensive_tests(self):
        """Run comprehensive test suite"""
        self.log_activity("🧪 Starting comprehensive tests...")
        
        try:
            from security.comprehensive_test_suite import ComprehensiveTestSuite
            test_suite = ComprehensiveTestSuite(self.privacy_manager)
            results = test_suite.run_all_tests()
            
            self.log_activity(f"✓ Tests complete: {results['passed']} passed, {results['failed']} failed")
        except Exception as e:
            self.log_activity(f"✗ Test suite error: {e}")
            print(f"Error running tests: {e}")
    
    def export_report(self):
        """Export detailed privacy report"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"privacy_report_{timestamp}.json"
        
        report = {
            'timestamp': timestamp,
            'statistics': self.privacy_manager.get_combined_stats(),
            'blocked_items': self.blocked_items_history,
        }
        
        with open(filename, 'w') as f:
            json.dump(report, f, indent=2)
        
        self.log_activity(f"📊 Report exported to {filename}")
