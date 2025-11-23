"""
Port Scanner Viewer - Comprehensive device port scanning and threat analysis
"""

from PyQt5.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel,
                             QTableWidget, QTableWidgetItem, QPushButton,
                             QGroupBox, QMessageBox, QHeaderView, QProgressBar,
                             QTextEdit, QCheckBox, QDialog, QDialogButtonBox)
from PyQt5.QtCore import Qt, pyqtSignal, QThread
from PyQt5.QtGui import QFont, QColor
from security.port_scanner import PortScanner
import json


class ScanThread(QThread):
    """Thread for running port scans"""
    progress = pyqtSignal(int, int)
    finished = pyqtSignal(list)

    def __init__(self, quick_scan=False):
        super().__init__()
        self.quick_scan = quick_scan
        self.scanner = PortScanner()

    def run(self):
        """Run the port scan"""
        results = self.scanner.scan_device(
            quick_scan=self.quick_scan,
            callback=self.on_progress
        )
        self.finished.emit(results)

    def on_progress(self, current, total):
        """Progress callback"""
        self.progress.emit(current, total)


class BackdoorAnalysisDialog(QDialog):
    """Dialog for showing detailed backdoor analysis"""

    def __init__(self, port_info, parent=None):
        super().__init__(parent)
        self.port_info = port_info
        self.scanner = PortScanner()
        self.init_ui()

    def init_ui(self):
        """Initialize the dialog UI"""
        self.setWindowTitle(f"Backdoor Analysis - Port {self.port_info['port']}")
        self.setMinimumWidth(700)
        self.setMinimumHeight(600)

        layout = QVBoxLayout()

        # Title
        title = QLabel(f"🔍 Detailed Threat Analysis - Port {self.port_info['port']}")
        title_font = QFont()
        title_font.setPointSize(14)
        title_font.setBold(True)
        title.setFont(title_font)
        layout.addWidget(title)

        # Threat level indicator
        threat_level = self.port_info.get('threat_level', 'safe')
        level_text = QLabel(f"Threat Level: {threat_level.upper()}")

        if threat_level == 'critical':
            level_text.setStyleSheet("color: #B71C1C; font-weight: bold; font-size: 13px;")
        elif threat_level == 'high':
            level_text.setStyleSheet("color: #D32F2F; font-weight: bold; font-size: 13px;")
        elif threat_level == 'medium':
            level_text.setStyleSheet("color: #F57C00; font-weight: bold; font-size: 13px;")
        else:
            level_text.setStyleSheet("color: #388E3C; font-weight: bold; font-size: 13px;")

        layout.addWidget(level_text)

        # Analyze backdoor activity
        analysis = self.scanner.analyze_backdoor_activity(self.port_info)

        # Create text display
        text_edit = QTextEdit()
        text_edit.setReadOnly(True)
        text_edit.setStyleSheet("font-family: monospace; font-size: 11px;")

        analysis_text = self._format_analysis(analysis)
        text_edit.setPlainText(analysis_text)

        layout.addWidget(text_edit)

        # Buttons
        button_box = QDialogButtonBox(QDialogButtonBox.Close)
        button_box.rejected.connect(self.reject)
        layout.addWidget(button_box)

        self.setLayout(layout)

    def _format_analysis(self, analysis):
        """Format analysis results as text"""
        text = []

        text.append("=" * 80)
        text.append("BACKDOOR & THREAT ANALYSIS REPORT")
        text.append("=" * 80)
        text.append("")

        # Port information
        text.append(f"Port: {self.port_info['port']}")
        text.append(f"Service: {self.port_info['service']}")
        text.append(f"State: {self.port_info['state']}")
        text.append(f"Threat Type: {self.port_info['threat_type']}")
        text.append(f"Is Backdoor: {'YES ⚠️' if self.port_info['is_backdoor'] else 'NO'}")
        text.append(f"Is Legitimate: {'YES' if self.port_info['is_legitimate'] else 'NO ⚠️'}")
        text.append("")

        # Process information
        if self.port_info['process']:
            text.append("-" * 80)
            text.append("PROCESS INFORMATION")
            text.append("-" * 80)
            proc = self.port_info['process']
            text.append(f"PID: {proc['pid']}")
            text.append(f"Name: {proc['name']}")
            text.append(f"Executable: {proc['exe']}")
            text.append(f"Command Line: {proc['cmdline']}")
            text.append(f"User: {proc['username']}")
            text.append(f"Started: {proc['create_time']}")
            text.append("")

        # Malicious activities
        if analysis['malicious_activities']:
            text.append("-" * 80)
            text.append("MALICIOUS ACTIVITIES DETECTED")
            text.append("-" * 80)
            for activity in analysis['malicious_activities']:
                text.append(f"⚠️  {activity}")
            text.append("")

        # Attacker information
        if analysis['attacker_info']:
            text.append("-" * 80)
            text.append("ATTACKER INFORMATION")
            text.append("-" * 80)
            for idx, attacker in enumerate(analysis['attacker_info'], 1):
                text.append(f"\nAttacker #{idx}:")
                text.append(f"  IP Address: {attacker['ip']}")
                text.append(f"  Connection: {attacker['connection']}")
                text.append(f"  Status: {attacker['status']}")
                text.append(f"  Active: {'YES ⚠️ (LIVE CONNECTION)' if attacker['active'] else 'NO'}")
                text.append(f"  First Seen: {attacker['first_seen']}")

                if attacker['location']:
                    geo = attacker['location']
                    text.append(f"\n  Geographic Location:")
                    text.append(f"    Country: {geo.get('country', 'Unknown')}")
                    text.append(f"    Region: {geo.get('regionName', 'Unknown')}")
                    text.append(f"    City: {geo.get('city', 'Unknown')}")
                    text.append(f"    ISP: {geo.get('isp', 'Unknown')}")
                    text.append(f"    Organization: {geo.get('org', 'Unknown')}")
                    text.append(f"    Timezone: {geo.get('timezone', 'Unknown')}")
            text.append("")

        # Data exfiltration
        if analysis['data_exfiltration']:
            text.append("-" * 80)
            text.append("DATA EXFILTRATION DETECTED")
            text.append("-" * 80)
            for data in analysis['data_exfiltration']:
                text.append(f"⚠️  {data}")
            text.append("")

        # Compromised data
        if analysis['compromised_data']:
            text.append("-" * 80)
            text.append("POTENTIALLY COMPROMISED DATA")
            text.append("-" * 80)
            for data in analysis['compromised_data']:
                text.append(f"⚠️  {data}")
            text.append("")

        # Recommendations
        if self.port_info['recommendations']:
            text.append("-" * 80)
            text.append("SECURITY RECOMMENDATIONS")
            text.append("-" * 80)
            for idx, rec in enumerate(self.port_info['recommendations'], 1):
                text.append(f"{idx}. {rec}")
            text.append("")

        # Active connections
        if self.port_info['connections']:
            text.append("-" * 80)
            text.append("ACTIVE CONNECTIONS")
            text.append("-" * 80)
            for conn in self.port_info['connections']:
                text.append(f"  Local: {conn['local_addr']}")
                text.append(f"  Remote: {conn['remote_addr']}")
                text.append(f"  Status: {conn['status']}")
                if conn['geo_location']:
                    text.append(f"  Location: {conn['geo_location'].get('city', 'Unknown')}, {conn['geo_location'].get('country', 'Unknown')}")
                text.append("")

        text.append("=" * 80)
        text.append("END OF REPORT")
        text.append("=" * 80)

        return '\n'.join(text)


class PortScannerViewer(QWidget):
    """Widget for port scanning and threat analysis"""

    back_requested = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.scanner = PortScanner()
        self.scan_results = []
        self.scan_thread = None
        self.init_ui()

    def init_ui(self):
        """Initialize the user interface"""
        layout = QVBoxLayout()
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(10)

        # Header
        header_layout = QHBoxLayout()

        title_label = QLabel("🔒 System Port Scanner & Security Analyzer")
        title_font = QFont()
        title_font.setPointSize(16)
        title_font.setBold(True)
        title_label.setFont(title_font)
        header_layout.addWidget(title_label)

        header_layout.addStretch()

        layout.addLayout(header_layout)

        # Description
        desc_label = QLabel("Scan your device for open ports, detect backdoors, and analyze security threats")
        desc_label.setStyleSheet("color: #666; font-size: 11px;")
        layout.addWidget(desc_label)

        # Control buttons
        button_layout = QHBoxLayout()

        self.back_button = QPushButton("← Back")
        self.back_button.setMinimumWidth(100)
        self.back_button.clicked.connect(self.on_back_clicked)
        button_layout.addWidget(self.back_button)

        button_layout.addStretch()

        self.quick_scan_checkbox = QCheckBox("Quick Scan (Common Ports Only)")
        self.quick_scan_checkbox.setChecked(True)
        button_layout.addWidget(self.quick_scan_checkbox)

        self.scan_button = QPushButton("🔍 Start Scan")
        self.scan_button.setMinimumWidth(150)
        self.scan_button.setStyleSheet("background-color: #4CAF50; color: white; font-weight: bold; font-size: 13px;")
        self.scan_button.clicked.connect(self.start_scan)
        button_layout.addWidget(self.scan_button)

        layout.addLayout(button_layout)

        # Progress bar
        self.progress_bar = QProgressBar()
        self.progress_bar.setVisible(False)
        self.progress_bar.setStyleSheet("""
            QProgressBar {
                border: 2px solid #ccc;
                border-radius: 5px;
                text-align: center;
                height: 25px;
            }
            QProgressBar::chunk {
                background-color: #4CAF50;
            }
        """)
        layout.addWidget(self.progress_bar)

        # Statistics
        stats_layout = QHBoxLayout()
        self.stats_label = QLabel("No scan performed yet")
        self.stats_label.setStyleSheet("font-weight: bold; font-size: 12px;")
        stats_layout.addWidget(self.stats_label)
        stats_layout.addStretch()
        layout.addLayout(stats_layout)

        # Results table
        group = QGroupBox("Scan Results")
        group_layout = QVBoxLayout()

        self.results_table = QTableWidget()
        self.results_table.setColumnCount(8)
        self.results_table.setHorizontalHeaderLabels([
            "Port", "State", "Service", "Process", "Threat Level", "Threat Type", "Actions", "Details"
        ])

        # Configure table
        header = self.results_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.Stretch)
        header.setSectionResizeMode(3, QHeaderView.Stretch)
        header.setSectionResizeMode(4, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(5, QHeaderView.Stretch)
        header.setSectionResizeMode(6, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(7, QHeaderView.ResizeToContents)

        self.results_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.results_table.setSelectionBehavior(QTableWidget.SelectRows)

        group_layout.addWidget(self.results_table)
        group.setLayout(group_layout)
        layout.addWidget(group)

        self.setLayout(layout)

    def start_scan(self):
        """Start port scanning"""
        if self.scan_thread and self.scan_thread.isRunning():
            QMessageBox.warning(self, "Scan in Progress", "A scan is already running. Please wait.")
            return

        # Confirm scan
        reply = QMessageBox.question(
            self,
            'Start Port Scan',
            'This will scan all ports on your local device. Continue?',
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.Yes
        )

        if reply != QMessageBox.Yes:
            return

        # Clear previous results
        self.results_table.setRowCount(0)
        self.scan_results.clear()

        # Setup progress bar
        self.progress_bar.setVisible(True)
        self.progress_bar.setValue(0)
        self.scan_button.setEnabled(False)
        self.stats_label.setText("Scanning...")

        # Start scan thread
        quick_scan = self.quick_scan_checkbox.isChecked()
        self.scan_thread = ScanThread(quick_scan=quick_scan)
        self.scan_thread.progress.connect(self.on_scan_progress)
        self.scan_thread.finished.connect(self.on_scan_finished)
        self.scan_thread.start()

    def on_scan_progress(self, current, total):
        """Handle scan progress updates"""
        progress = int((current / total) * 100)
        self.progress_bar.setValue(progress)
        self.stats_label.setText(f"Scanning... {current}/{total} ports")

    def on_scan_finished(self, results):
        """Handle scan completion"""
        self.scan_results = results
        self.progress_bar.setVisible(False)
        self.scan_button.setEnabled(True)

        # Update statistics
        total_open = len(results)
        backdoors = sum(1 for r in results if r['is_backdoor'])
        critical = sum(1 for r in results if r['threat_level'] == 'critical')
        high = sum(1 for r in results if r['threat_level'] == 'high')

        stats_text = f"Found {total_open} open port(s) | "
        stats_text += f"🔴 {critical} Critical | "
        stats_text += f"🟠 {high} High | "
        stats_text += f"⚠️ {backdoors} Backdoor(s)"
        self.stats_label.setText(stats_text)

        # Populate table
        self.populate_results_table()

        # Show warning if backdoors found
        if backdoors > 0:
            QMessageBox.warning(
                self,
                "Backdoors Detected!",
                f"Found {backdoors} potential backdoor(s) on your system!\n\n"
                "Please review the results and take immediate action."
            )

    def populate_results_table(self):
        """Populate the results table"""
        self.results_table.setRowCount(len(self.scan_results))

        for row, result in enumerate(self.scan_results):
            # Port
            port_item = QTableWidgetItem(str(result['port']))
            self.results_table.setItem(row, 0, port_item)

            # State
            state_item = QTableWidgetItem(result['state'])
            self.results_table.setItem(row, 1, state_item)

            # Service
            service_item = QTableWidgetItem(result['service'])
            self.results_table.setItem(row, 2, service_item)

            # Process
            if result['process']:
                process_text = f"{result['process']['name']} (PID: {result['process']['pid']})"
            else:
                process_text = "Unknown"
            process_item = QTableWidgetItem(process_text)
            self.results_table.setItem(row, 3, process_item)

            # Threat Level
            threat_level = result['threat_level']
            threat_item = QTableWidgetItem(threat_level.upper())

            if threat_level == 'critical':
                threat_item.setForeground(QColor(183, 28, 28))
                threat_item.setBackground(QColor(255, 205, 210))
            elif threat_level == 'high':
                threat_item.setForeground(QColor(211, 47, 47))
                threat_item.setBackground(QColor(255, 224, 178))
            elif threat_level == 'medium':
                threat_item.setForeground(QColor(245, 124, 0))

            self.results_table.setItem(row, 4, threat_item)

            # Threat Type
            threat_type_item = QTableWidgetItem(result['threat_type'])
            self.results_table.setItem(row, 5, threat_type_item)

            # Close button
            close_btn = QPushButton("Close Port")
            close_btn.setStyleSheet("background-color: #f44336; color: white; font-weight: bold;")
            close_btn.clicked.connect(lambda checked, r=result: self.close_port(r))
            self.results_table.setCellWidget(row, 6, close_btn)

            # Details button
            details_btn = QPushButton("Analyze")
            details_btn.setStyleSheet("background-color: #2196F3; color: white; font-weight: bold;")
            details_btn.clicked.connect(lambda checked, r=result: self.show_details(r))
            self.results_table.setCellWidget(row, 7, details_btn)

            # Highlight backdoors
            if result['is_backdoor']:
                for col in range(6):
                    item = self.results_table.item(row, col)
                    if item:
                        item.setBackground(QColor(255, 205, 210))
                        item.setForeground(QColor(183, 28, 28))

    def close_port(self, port_info):
        """Close a specific port"""
        port = port_info['port']

        reply = QMessageBox.question(
            self,
            'Close Port',
            f"Are you sure you want to close port {port}?\n\n"
            f"Service: {port_info['service']}\n"
            f"This will terminate the process using this port.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No
        )

        if reply == QMessageBox.Yes:
            result = self.scanner.close_port(port)

            if result['success']:
                QMessageBox.information(self, "Success", result['message'])
                # Re-scan to update results
                self.start_scan()
            else:
                QMessageBox.critical(self, "Error", result['message'])

    def show_details(self, port_info):
        """Show detailed analysis for a port"""
        dialog = BackdoorAnalysisDialog(port_info, self)
        dialog.exec_()

    def on_back_clicked(self):
        """Handle back button click"""
        self.back_requested.emit()
