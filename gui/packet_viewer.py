"""
Packet Viewer - Live Packet Capture and Display
"""

from PyQt5.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel,
                             QTableWidget, QTableWidgetItem, QPushButton,
                             QGroupBox, QFileDialog, QMessageBox, QHeaderView, QCheckBox)
from PyQt5.QtCore import Qt, pyqtSignal, QTimer
from PyQt5.QtGui import QFont, QColor
from datetime import datetime
from network.packet_capture import PacketCapture
from .packet_details import PacketDetails
from .threat_packet_viewer import ThreatPacketViewer
import config
import os


class PacketViewer(QWidget):
    """Widget for viewing live packet capture"""

    back_requested = pyqtSignal()

    def __init__(self, parent=None, privacy_manager=None):
        super().__init__(parent)
        self.interface_name = None
        self.packet_capture = None
        self.packets = []
        self.is_capturing = False
        self.privacy_manager = privacy_manager
        self.init_ui()

        # Timer for updating packet display
        self.update_timer = QTimer()
        self.update_timer.timeout.connect(self.update_packet_table)

    def init_ui(self):
        """Initialize the user interface"""
        layout = QVBoxLayout()
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(10)

        # Header
        header_layout = QHBoxLayout()

        self.title_label = QLabel("Packet Capture")
        title_font = QFont()
        title_font.setPointSize(16)
        title_font.setBold(True)
        self.title_label.setFont(title_font)
        header_layout.addWidget(self.title_label)

        header_layout.addStretch()

        # Status label
        self.status_label = QLabel("Status: Stopped")
        self.status_label.setStyleSheet("color: #999; font-weight: bold;")
        header_layout.addWidget(self.status_label)

        layout.addLayout(header_layout)

        # Control buttons
        button_layout = QHBoxLayout()

        self.back_button = QPushButton("← Back")
        self.back_button.setMinimumWidth(100)
        self.back_button.clicked.connect(self.on_back_clicked)
        button_layout.addWidget(self.back_button)

        button_layout.addStretch()

        self.start_button = QPushButton("Start Capture")
        self.start_button.setMinimumWidth(120)
        self.start_button.setStyleSheet("background-color: #4CAF50; color: white; font-weight: bold;")
        self.start_button.clicked.connect(self.start_capture)
        button_layout.addWidget(self.start_button)

        self.stop_button = QPushButton("Stop Capture")
        self.stop_button.setMinimumWidth(120)
        self.stop_button.setStyleSheet("background-color: #f44336; color: white; font-weight: bold;")
        self.stop_button.setEnabled(False)
        self.stop_button.clicked.connect(self.stop_capture)
        button_layout.addWidget(self.stop_button)

        self.restart_button = QPushButton("Restart")
        self.restart_button.setMinimumWidth(100)
        self.restart_button.setStyleSheet("background-color: #FF9800; color: white; font-weight: bold;")
        self.restart_button.setEnabled(False)
        self.restart_button.clicked.connect(self.restart_capture)
        button_layout.addWidget(self.restart_button)

        self.save_button = QPushButton("Save to TXT")
        self.save_button.setMinimumWidth(120)
        self.save_button.setStyleSheet("background-color: #2196F3; color: white; font-weight: bold;")
        self.save_button.clicked.connect(self.save_to_file)
        button_layout.addWidget(self.save_button)

        layout.addLayout(button_layout)

        # Packet statistics
        stats_layout = QHBoxLayout()
        self.packet_count_label = QLabel("Total Packets: 0")
        self.packet_count_label.setStyleSheet("font-weight: bold;")
        stats_layout.addWidget(self.packet_count_label)

        self.incoming_label = QLabel("Incoming: 0")
        self.incoming_label.setStyleSheet("color: #2196F3; font-weight: bold;")
        stats_layout.addWidget(self.incoming_label)

        self.outgoing_label = QLabel("Outgoing: 0")
        self.outgoing_label.setStyleSheet("color: #4CAF50; font-weight: bold;")
        stats_layout.addWidget(self.outgoing_label)

        stats_layout.addStretch()
        layout.addLayout(stats_layout)

        # Malicious activity counters with icons
        malicious_layout = QHBoxLayout()
        malicious_layout.setSpacing(20)

        # Total malicious
        self.total_malicious_label = QLabel("⚠️ Total Malicious: 0")
        self.total_malicious_label.setStyleSheet("color: #FF5722; font-weight: bold; font-size: 13px;")
        self.total_malicious_label.setCursor(Qt.PointingHandCursor)
        self.total_malicious_label.mousePressEvent = lambda event, t="total": self.handle_threat_label_click(event, t)
        malicious_layout.addWidget(self.total_malicious_label)

        # Incoming malicious
        self.incoming_malicious_label = QLabel("🔴 Incoming Threats: 0")
        self.incoming_malicious_label.setStyleSheet("color: #D32F2F; font-weight: bold; font-size: 13px;")
        self.incoming_malicious_label.setCursor(Qt.PointingHandCursor)
        self.incoming_malicious_label.mousePressEvent = lambda event, t="incoming": self.handle_threat_label_click(event, t)
        malicious_layout.addWidget(self.incoming_malicious_label)

        # Outgoing malicious
        self.outgoing_malicious_label = QLabel("🟠 Outgoing Threats: 0")
        self.outgoing_malicious_label.setStyleSheet("color: #F57C00; font-weight: bold; font-size: 13px;")
        self.outgoing_malicious_label.setCursor(Qt.PointingHandCursor)
        self.outgoing_malicious_label.mousePressEvent = lambda event, t="outgoing": self.handle_threat_label_click(event, t)
        malicious_layout.addWidget(self.outgoing_malicious_label)

        malicious_layout.addStretch()

        self.auto_blocker_checkbox = QCheckBox("Auto-Threat Blocker")
        self.auto_blocker_checkbox.setStyleSheet("font-weight: bold;")
        self.auto_blocker_checkbox.toggled.connect(self.handle_auto_blocker_toggle)
        malicious_layout.addWidget(self.auto_blocker_checkbox)

        layout.addLayout(malicious_layout)

        # Packet table
        group = QGroupBox("Captured Packets")
        group_layout = QVBoxLayout()

        self.packet_table = QTableWidget()
        self.packet_table.setColumnCount(7)
        self.packet_table.setHorizontalHeaderLabels([
            "No.", "Time", "Source", "Destination", "Protocol", "Length", "Info"
        ])

        # Configure table
        header = self.packet_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.Stretch)
        header.setSectionResizeMode(3, QHeaderView.Stretch)
        header.setSectionResizeMode(4, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(5, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(6, QHeaderView.Stretch)

        self.packet_table.setSelectionBehavior(QTableWidget.SelectRows)
        self.packet_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.packet_table.doubleClicked.connect(self.show_packet_details)

        group_layout.addWidget(self.packet_table)
        group.setLayout(group_layout)
        layout.addWidget(group)

        self.setLayout(layout)

    def set_interface(self, interface_name):
        """Set the network interface to capture on"""
        self.interface_name = interface_name
        self.title_label.setText(f"Packet Capture - {interface_name}")
        self.packets.clear()
        self.packet_table.setRowCount(0)
        self.update_statistics()

    def start_capture(self):
        """Start packet capture"""
        if not self.interface_name:
            QMessageBox.warning(self, "Error", "No interface selected")
            return

        try:
            # Pass privacy engine to packet capture for threat detection
            privacy_engine = None
            if self.privacy_manager and hasattr(self.privacy_manager, 'privacy_engine'):
                privacy_engine = self.privacy_manager.privacy_engine
            
            self.packet_capture = PacketCapture(self.interface_name, privacy_engine=privacy_engine)
            
            # Enable auto-blocker by default
            self.auto_blocker_checkbox.setChecked(True)
            
            self.packet_capture.start()
            self.is_capturing = True

            # Update UI
            self.start_button.setEnabled(False)
            self.stop_button.setEnabled(True)
            self.restart_button.setEnabled(True)
            self.status_label.setText("Status: Capturing")
            self.status_label.setStyleSheet("color: #4CAF50; font-weight: bold;")

            # Start update timer
            self.update_timer.start(config.REFRESH_RATE)

        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to start capture:\n{str(e)}")

    def stop_capture(self):
        """Stop packet capture"""
        if self.packet_capture:
            self.packet_capture.stop()
            self.is_capturing = False

            # Update UI
            self.start_button.setEnabled(True)
            self.stop_button.setEnabled(False)
            self.status_label.setText("Status: Stopped")
            self.status_label.setStyleSheet("color: #f44336; font-weight: bold;")

            # Stop update timer
            self.update_timer.stop()

    def restart_capture(self):
        """Restart packet capture"""
        self.stop_capture()
        self.packets.clear()
        self.packet_table.setRowCount(0)
        self.update_statistics()
        self.start_capture()

    def update_packet_table(self):
        """Update packet table with new packets"""
        if not self.packet_capture:
            return

        new_packets = self.packet_capture.get_packets()
        if not new_packets:
            return

        for packet_data in new_packets:
            self.packets.append(packet_data)

            row = self.packet_table.rowCount()
            self.packet_table.insertRow(row)

            # Packet number
            self.packet_table.setItem(row, 0, QTableWidgetItem(str(len(self.packets))))

            # Time
            time_item = QTableWidgetItem(packet_data['time'])
            self.packet_table.setItem(row, 1, time_item)

            # Source
            src_item = QTableWidgetItem(packet_data['src'])
            self.packet_table.setItem(row, 2, src_item)

            # Destination
            dst_item = QTableWidgetItem(packet_data['dst'])
            self.packet_table.setItem(row, 3, dst_item)

            # Protocol
            protocol_item = QTableWidgetItem(packet_data['protocol'])
            self.packet_table.setItem(row, 4, protocol_item)

            # Length
            length_item = QTableWidgetItem(str(packet_data['length']))
            self.packet_table.setItem(row, 5, length_item)

            # Info
            info_item = QTableWidgetItem(packet_data['info'])
            self.packet_table.setItem(row, 6, info_item)

            # Color code by direction and threat level
            threat_info = packet_data.get('threat_info', {})
            is_blocked = packet_data.get('blocked', False)
            
            if threat_info.get('is_malicious'):
                if is_blocked:
                    # Blocked malicious packets - show in GREEN (successfully defended)
                    for col in range(7):
                        self.packet_table.item(row, col).setBackground(QColor(200, 230, 201))  # Light green
                        self.packet_table.item(row, col).setForeground(QColor(27, 94, 32))  # Dark green
                    # Add blocked indicator to info column
                    info_text = self.packet_table.item(row, 6).text()
                    self.packet_table.item(row, 6).setText(f"🛡️ BLOCKED - {info_text}")
                else:
                    # Unblocked malicious packets - show in RED (threat detected but not yet blocked)
                    for col in range(7):
                        self.packet_table.item(row, col).setBackground(QColor(255, 205, 210))
                        self.packet_table.item(row, col).setForeground(QColor(183, 28, 28))
            elif packet_data.get('direction') == 'incoming':
                for col in range(7):
                    self.packet_table.item(row, col).setBackground(QColor(227, 242, 253))
            elif packet_data.get('direction') == 'outgoing':
                for col in range(7):
                    self.packet_table.item(row, col).setBackground(QColor(232, 245, 233))

        # Limit displayed packets
        while self.packet_table.rowCount() > config.MAX_DISPLAY_PACKETS:
            self.packet_table.removeRow(0)

        # Scroll to bottom
        self.packet_table.scrollToBottom()

        # Update statistics
        self.update_statistics()

    def update_statistics(self):
        """Update packet statistics"""
        total = len(self.packets)
        incoming = sum(1 for p in self.packets if p.get('direction') == 'incoming')
        outgoing = sum(1 for p in self.packets if p.get('direction') == 'outgoing')

        self.packet_count_label.setText(f"Total Packets: {total}")
        self.incoming_label.setText(f"Incoming: {incoming}")
        self.outgoing_label.setText(f"Outgoing: {outgoing}")

        # Update malicious counters
        if self.packet_capture:
            malicious_counts = self.packet_capture.get_malicious_counts()
            self.total_malicious_label.setText(f"⚠️ Total Malicious: {malicious_counts['total']}")
            self.incoming_malicious_label.setText(f"🔴 Incoming Threats: {malicious_counts['incoming']}")
            self.outgoing_malicious_label.setText(f"🟠 Outgoing Threats: {malicious_counts['outgoing']}")

    def show_packet_details(self, index):
        """Show detailed packet information"""
        row = index.row()
        if row < len(self.packets):
            packet_data = self.packets[row]
            dialog = PacketDetails(packet_data, self.packet_capture, self)
            dialog.exec_()

    def save_to_file(self):
        """Save captured packets to text file"""
        if not self.packets:
            QMessageBox.information(self, "Info", "No packets to save")
            return

        filename, _ = QFileDialog.getSaveFileName(
            self,
            "Save Packets",
            f"capture_{self.interface_name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt",
            "Text Files (*.txt)"
        )

        if filename:
            try:
                from utils.file_handler import FileHandler
                FileHandler.save_packets_to_txt(self.packets, filename)
                QMessageBox.information(
                    self,
                    "Success",
                    f"Saved {len(self.packets)} packets to:\n{filename}"
                )
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to save file:\n{str(e)}")

    def handle_auto_blocker_toggle(self, checked):
        """Handle the toggling of the auto-threat blocker"""
        if self.packet_capture:
            self.packet_capture.set_auto_blocker_state(checked)
            status = "ENABLED ✅" if checked else "DISABLED ❌"
            print(f"\n{'='*60}")
            print(f"🛡️  AUTO-THREAT BLOCKER: {status}")
            print(f"{'='*60}")
            if checked:
                print("✓ Malicious IPs will be blocked automatically")
                print("✓ Port scans will trigger immediate blocking")
                print("✓ DDoS attacks will be stopped")
            else:
                print("⚠️  System is in MONITORING mode only")
                print("⚠️  Threats will be detected but NOT blocked")
                print("⚠️  Releasing all previously blocked IPs...")
                self.packet_capture.unblock_all_ips()
            print(f"{'='*60}\n")
        else:
            print(f"⚠️  Auto-Threat Blocker setting will apply when capture starts")

    def handle_threat_label_click(self, event, threat_type):
        """Handle clicks on threat counter labels"""
        if not self.packets:
            return

        filtered_packets = []
        title = ""

        if threat_type == "total":
            title = "All Malicious Packets"
            filtered_packets = [p for p in self.packets if p.get('threat_info', {}).get('is_malicious')]
        elif threat_type == "incoming":
            title = "Incoming Threats"
            filtered_packets = [p for p in self.packets if p.get('threat_info', {}).get('is_malicious') and p.get('direction') == 'incoming']
        elif threat_type == "outgoing":
            title = "Outgoing Threats"
            filtered_packets = [p for p in self.packets if p.get('threat_info', {}).get('is_malicious') and p.get('direction') == 'outgoing']

        if not filtered_packets:
            QMessageBox.information(self, "No Threats", f"No {threat_type} threats detected.")
            return

        dialog = ThreatPacketViewer(filtered_packets, title, self, self.packet_capture)
        dialog.exec_()

    def on_back_clicked(self):
        """Handle back button click"""
        self.back_requested.emit()
