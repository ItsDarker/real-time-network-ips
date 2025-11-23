"""
Packet Details - Detailed Packet Information Dialog
"""

from PyQt5.QtWidgets import (QDialog, QVBoxLayout, QHBoxLayout, QLabel,
                             QTextEdit, QGroupBox, QPushButton, QTabWidget,
                             QWidget, QTableWidget, QTableWidgetItem, QListWidget, QMessageBox)
from PyQt5.QtCore import Qt
from PyQt5.QtGui import QFont, QColor
from network.packet_analyzer import PacketAnalyzer


class PacketDetails(QDialog):
    """Dialog for displaying detailed packet information"""

    def __init__(self, packet_data, packet_capture, parent=None):
        super().__init__(parent)
        self.packet_data = packet_data
        self.packet_capture = packet_capture
        self.analyzer = PacketAnalyzer()
        self.init_ui()
        self.load_details()

    def init_ui(self):
        """Initialize the user interface"""
        self.setWindowTitle("Packet Details")
        self.setMinimumSize(800, 600)

        layout = QVBoxLayout()
        layout.setContentsMargins(15, 15, 15, 15)
        layout.setSpacing(10)

        # Title
        title = QLabel(f"Packet #{self.packet_data.get('number', 'N/A')}")
        title_font = QFont()
        title_font.setPointSize(14)
        title_font.setBold(True)
        title.setFont(title_font)
        layout.addWidget(title)

        # Tab widget for different information sections
        self.tabs = QTabWidget()

        # Summary tab
        self.summary_tab = self.create_summary_tab()
        self.tabs.addTab(self.summary_tab, "Summary")

        # Protocol details tab
        self.protocol_tab = self.create_protocol_tab()
        self.tabs.addTab(self.protocol_tab, "Protocol Details")

        # Geolocation tab
        self.geo_tab = self.create_geolocation_tab()
        self.tabs.addTab(self.geo_tab, "Geolocation")

        # Threat Analysis tab
        self.threat_tab = self.create_threat_tab()
        self.tabs.addTab(self.threat_tab, "Threat Analysis")

        # Fingerprinting tab
        self.fingerprinting_tab = self.create_fingerprinting_tab()
        self.tabs.addTab(self.fingerprinting_tab, "Fingerprinting")

        # Raw data tab
        self.raw_tab = self.create_raw_tab()
        self.tabs.addTab(self.raw_tab, "Raw Data")

        layout.addWidget(self.tabs)

        # Close button
        button_layout = QHBoxLayout()
        button_layout.addStretch()

        # Always show Block IP button (for any packet with source/dest IP)
        ip_to_block = self.packet_data.get('dst') if self.packet_data.get('direction') == 'outgoing' else self.packet_data.get('src')
        if ip_to_block and ip_to_block != 'N/A':
            self.block_button = QPushButton("Block IP")
            self.block_button.setMinimumWidth(100)
            self.block_button.setStyleSheet("background-color: #f44336; color: white; font-weight: bold;")
            self.block_button.clicked.connect(self.block_ip)
            button_layout.addWidget(self.block_button)

        if self.packet_data.get('threat_info', {}).get('is_malicious'):
            self.trust_button = QPushButton("Trust IP")
            self.trust_button.setMinimumWidth(100)
            self.trust_button.setStyleSheet("background-color: #4CAF50; color: white; font-weight: bold;")
            self.trust_button.clicked.connect(self.trust_ip)
            button_layout.addWidget(self.trust_button)

        close_button = QPushButton("Close")
        close_button.setMinimumWidth(100)
        close_button.clicked.connect(self.close)
        button_layout.addWidget(close_button)

        layout.addLayout(button_layout)

        self.setLayout(layout)

    def trust_ip(self):
        """Trust the IP address of the current packet"""
        ip_to_trust = self.packet_data.get('dst') if self.packet_data.get('direction') == 'outgoing' else self.packet_data.get('src')
        if ip_to_trust and self.packet_capture:
            self.packet_capture.trust_ip(ip_to_trust)
            QMessageBox.information(self, "IP Trusted", f"The IP address {ip_to_trust} has been trusted and unblocked.\n\nThis IP will not be blocked even when auto-blocker is enabled.")
            self.trust_button.setEnabled(False)

    def block_ip(self):
        """Manually block the IP address of the current packet"""
        ip_to_block = self.packet_data.get('dst') if self.packet_data.get('direction') == 'outgoing' else self.packet_data.get('src')
        if ip_to_block and self.packet_capture:
            reply = QMessageBox.question(
                self,
                "Block IP",
                f"Are you sure you want to block {ip_to_block}?\n\nThis will immediately block all traffic from/to this IP address.",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No
            )

            if reply == QMessageBox.Yes:
                success = self.packet_capture.block_ip_manually(ip_to_block)
                if success:
                    QMessageBox.information(self, "IP Blocked", f"The IP address {ip_to_block} has been blocked.\n\nAll traffic from/to this IP will be rejected.")
                    self.block_button.setEnabled(False)
                else:
                    QMessageBox.warning(self, "Block Failed", f"Failed to block {ip_to_block}.\n\nMake sure you have administrator/sudo privileges.")

    def create_summary_tab(self):
        """Create summary information tab"""
        widget = QWidget()
        layout = QVBoxLayout()

        # Basic information table
        table = QTableWidget()
        table.setColumnCount(2)
        table.setHorizontalHeaderLabels(["Field", "Value"])
        table.horizontalHeader().setStretchLastSection(True)
        table.setEditTriggers(QTableWidget.NoEditTriggers)

        # Add basic info
        info = [
            ("Time", self.packet_data.get('time', 'N/A')),
            ("Source Address", self.packet_data.get('src', 'N/A')),
            ("Destination Address", self.packet_data.get('dst', 'N/A')),
            ("Protocol", self.packet_data.get('protocol', 'N/A')),
            ("Length", f"{self.packet_data.get('length', 0)} bytes"),
            ("Direction", self.packet_data.get('direction', 'N/A').capitalize()),
            ("Info", self.packet_data.get('info', 'N/A'))
        ]

        table.setRowCount(len(info))
        for row, (field, value) in enumerate(info):
            table.setItem(row, 0, QTableWidgetItem(field))
            value_item = QTableWidgetItem(str(value))
            table.setItem(row, 1, value_item)

        layout.addWidget(table)
        widget.setLayout(layout)
        return widget

    def create_protocol_tab(self):
        """Create protocol details tab"""
        widget = QWidget()
        layout = QVBoxLayout()

        # Protocol details table
        table = QTableWidget()
        table.setColumnCount(2)
        table.setHorizontalHeaderLabels(["Field", "Value"])
        table.horizontalHeader().setStretchLastSection(True)
        table.setEditTriggers(QTableWidget.NoEditTriggers)

        self.protocol_table = table
        layout.addWidget(table)

        widget.setLayout(layout)
        return widget

    def create_geolocation_tab(self):
        """Create geolocation information tab"""
        widget = QWidget()
        layout = QVBoxLayout()

        # Source geolocation
        src_group = QGroupBox("Source Location")
        src_layout = QVBoxLayout()
        self.src_geo_table = QTableWidget()
        self.src_geo_table.setColumnCount(2)
        self.src_geo_table.setHorizontalHeaderLabels(["Field", "Value"])
        self.src_geo_table.horizontalHeader().setStretchLastSection(True)
        self.src_geo_table.setEditTriggers(QTableWidget.NoEditTriggers)
        src_layout.addWidget(self.src_geo_table)
        src_group.setLayout(src_layout)
        layout.addWidget(src_group)

        # Destination geolocation
        dst_group = QGroupBox("Destination Location")
        dst_layout = QVBoxLayout()
        self.dst_geo_table = QTableWidget()
        self.dst_geo_table.setColumnCount(2)
        self.dst_geo_table.setHorizontalHeaderLabels(["Field", "Value"])
        self.dst_geo_table.horizontalHeader().setStretchLastSection(True)
        self.dst_geo_table.setEditTriggers(QTableWidget.NoEditTriggers)
        dst_layout.addWidget(self.dst_geo_table)
        dst_group.setLayout(dst_layout)
        layout.addWidget(dst_group)

        # Routing and Hop Information
        routing_group = QGroupBox("Network Routing Information")
        routing_layout = QVBoxLayout()
        self.routing_table = QTableWidget()
        self.routing_table.setColumnCount(2)
        self.routing_table.setHorizontalHeaderLabels(["Field", "Value"])
        self.routing_table.horizontalHeader().setStretchLastSection(True)
        self.routing_table.setEditTriggers(QTableWidget.NoEditTriggers)
        routing_layout.addWidget(self.routing_table)
        routing_group.setLayout(routing_layout)
        layout.addWidget(routing_group)

        widget.setLayout(layout)
        return widget

    def create_threat_tab(self):
        """Create threat analysis tab"""
        widget = QWidget()
        layout = QVBoxLayout()

        # Threat level indicator
        self.threat_level_label = QLabel()
        self.threat_level_label.setFont(QFont("", 12, QFont.Bold))
        layout.addWidget(self.threat_level_label)

        # Threat information table
        threat_table = QTableWidget()
        threat_table.setColumnCount(2)
        threat_table.setHorizontalHeaderLabels(["Field", "Value"])
        threat_table.horizontalHeader().setStretchLastSection(True)
        threat_table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.threat_table = threat_table
        layout.addWidget(threat_table)

        # Recommendations
        rec_group = QGroupBox("Security Recommendations")
        rec_layout = QVBoxLayout()
        self.recommendations_list = QListWidget()
        rec_layout.addWidget(self.recommendations_list)
        rec_group.setLayout(rec_layout)
        layout.addWidget(rec_group)

        # Indicators
        ind_group = QGroupBox("Threat Indicators")
        ind_layout = QVBoxLayout()
        self.indicators_list = QListWidget()
        self.indicators_list.setWordWrap(True)
        self.indicators_list.setFont(QFont("Courier", 9))  # Monospace for better formatting
        ind_layout.addWidget(self.indicators_list)
        ind_group.setLayout(ind_layout)
        layout.addWidget(ind_group)

        widget.setLayout(layout)
        return widget

    def create_fingerprinting_tab(self):
        """Create fingerprinting analysis tab"""
        widget = QWidget()
        layout = QVBoxLayout()

        # Fingerprinting status label
        self.fingerprinting_status_label = QLabel()
        self.fingerprinting_status_label.setFont(QFont("", 12, QFont.Bold))
        layout.addWidget(self.fingerprinting_status_label)

        # Detected signatures
        ind_group = QGroupBox("Detected Signatures")
        ind_layout = QVBoxLayout()
        self.fingerprinting_signatures_list = QListWidget()
        ind_layout.addWidget(self.fingerprinting_signatures_list)
        ind_group.setLayout(ind_layout)
        layout.addWidget(ind_group)

        widget.setLayout(layout)
        return widget

    def create_raw_tab(self):
        """Create raw data tab"""
        widget = QWidget()
        layout = QVBoxLayout()

        self.raw_text = QTextEdit()
        self.raw_text.setReadOnly(True)
        self.raw_text.setFont(QFont("Courier", 9))
        layout.addWidget(self.raw_text)

        widget.setLayout(layout)
        return widget

    def load_details(self):
        """Load and display detailed packet information"""
        # Analyze packet for detailed information
        analysis = self.analyzer.analyze_packet(self.packet_data)

        # Load protocol details
        if analysis.get('protocol_details'):
            self.load_protocol_details(analysis['protocol_details'])

        # Load geolocation
        if analysis.get('src_geo'):
            self.load_geolocation(self.src_geo_table, analysis['src_geo'])
        else:
            self.load_geolocation(self.src_geo_table, None)

        if analysis.get('dst_geo'):
            self.load_geolocation(self.dst_geo_table, analysis['dst_geo'])
        else:
            self.load_geolocation(self.dst_geo_table, None)

        # Load routing information
        if analysis.get('routing_info'):
            self.load_routing_info(analysis['routing_info'])

        # Load threat analysis
        threat_info = self.packet_data.get('threat_info', {})
        self.load_threat_analysis(threat_info)

        # Load fingerprinting analysis
        fingerprinting_info = analysis.get('fingerprinting')
        self.load_fingerprinting_analysis(fingerprinting_info)

        # Load raw data
        if analysis.get('raw_data'):
            self.raw_text.setPlainText(analysis['raw_data'])

    def load_fingerprinting_analysis(self, fingerprinting_info):
        """Load fingerprinting analysis information"""
        if not fingerprinting_info or not fingerprinting_info.get('is_fingerprinting'):
            self.fingerprinting_status_label.setText("No fingerprinting detected.")
            self.fingerprinting_status_label.setStyleSheet("color: #388E3C;")
            self.fingerprinting_signatures_list.addItem("No fingerprinting signatures found.")
            return

        self.fingerprinting_status_label.setText("⚠️ Potential Fingerprinting Detected")
        self.fingerprinting_status_label.setStyleSheet("color: #F57C00;")

        signatures = fingerprinting_info.get('detected_signatures', [])
        self.fingerprinting_signatures_list.clear()
        if signatures:
            for sig in signatures:
                self.fingerprinting_signatures_list.addItem(f"• {sig}")
        else:
            self.fingerprinting_signatures_list.addItem("No specific signatures found.")

    def load_protocol_details(self, details):
        """Load protocol-specific details"""
        self.protocol_table.setRowCount(len(details))

        for row, (field, value) in enumerate(details.items()):
            self.protocol_table.setItem(row, 0, QTableWidgetItem(str(field)))
            self.protocol_table.setItem(row, 1, QTableWidgetItem(str(value)))

    def load_geolocation(self, table, geo_data):
        """Load geolocation information"""
        if not geo_data:
            table.setRowCount(1)
            table.setItem(0, 0, QTableWidgetItem("Status"))
            table.setItem(0, 1, QTableWidgetItem("No geolocation data available"))
            return

        fields = [
            ("IP Address", geo_data.get('ip', 'N/A')),
            ("Country", geo_data.get('country', 'N/A')),
            ("Region", geo_data.get('region', 'N/A')),
            ("City", geo_data.get('city', 'N/A')),
            ("Latitude", geo_data.get('lat', 'N/A')),
            ("Longitude", geo_data.get('lon', 'N/A')),
            ("ISP", geo_data.get('isp', 'N/A')),
            ("Organization", geo_data.get('org', 'N/A')),
            ("Timezone", geo_data.get('timezone', 'N/A'))
        ]

        table.setRowCount(len(fields))
        for row, (field, value) in enumerate(fields):
            table.setItem(row, 0, QTableWidgetItem(field))
            table.setItem(row, 1, QTableWidgetItem(str(value)))

    def load_routing_info(self, routing_info):
        """Load routing and hop count information"""
        if not routing_info:
            self.routing_table.setRowCount(1)
            self.routing_table.setItem(0, 0, QTableWidgetItem("Status"))
            self.routing_table.setItem(0, 1, QTableWidgetItem("No routing information available"))
            return

        fields = [
            ("Estimated Hops", str(routing_info.get('estimated_hops', 'Unknown'))),
            ("Initial TTL (Estimated)", str(routing_info.get('initial_ttl_guess', 'Unknown'))),
            ("Hop Analysis", routing_info.get('hop_analysis', 'N/A')),
            ("Distance Classification", routing_info.get('distance_info', 'Unknown')),
            ("Traffic Direction", routing_info.get('traffic_direction', 'Unknown'))
        ]

        self.routing_table.setRowCount(len(fields))
        for row, (field, value) in enumerate(fields):
            field_item = QTableWidgetItem(field)
            value_item = QTableWidgetItem(str(value))
            
            # Color code based on hop count for visual impact
            if field == "Estimated Hops" and isinstance(routing_info.get('estimated_hops'), int):
                hops = routing_info.get('estimated_hops')
                if hops <= 3:
                    value_item.setForeground(QColor(56, 142, 60))  # Green for close
                elif hops <= 10:
                    value_item.setForeground(QColor(251, 140, 0))  # Orange for medium
                elif hops <= 20:
                    value_item.setForeground(QColor(211, 47, 47))  # Red for far
                else:
                    value_item.setForeground(QColor(136, 14, 79))  # Purple for very far
            
            self.routing_table.setItem(row, 0, field_item)
            self.routing_table.setItem(row, 1, value_item)

    def load_threat_analysis(self, threat_info):
        """Load threat analysis information"""
        is_malicious = threat_info.get('is_malicious', False)
        threat_level = threat_info.get('threat_level', 'safe')

        # Set threat level label
        if is_malicious:
            level_text = f"⚠️ THREAT DETECTED - Level: {threat_level.upper()}"
            if threat_level == 'critical':
                color = "#B71C1C"
            elif threat_level == 'high':
                color = "#D32F2F"
            elif threat_level == 'medium':
                color = "#F57C00"
            else:
                color = "#FFA000"
            self.threat_level_label.setStyleSheet(f"color: {color};")
        else:
            level_text = "✓ No Threat Detected - Packet appears safe"
            self.threat_level_label.setStyleSheet("color: #388E3C;")

        self.threat_level_label.setText(level_text)

        # Load threat details
        threat_details = [
            ("Is Malicious", "YES ⚠️" if is_malicious else "NO"),
            ("Threat Level", threat_level.upper()),
            ("Threat Type", threat_info.get('threat_type', 'None')),
            ("Description", threat_info.get('threat_description', 'N/A'))
        ]

        self.threat_table.setRowCount(len(threat_details))
        for row, (field, value) in enumerate(threat_details):
            field_item = QTableWidgetItem(field)
            value_item = QTableWidgetItem(str(value))

            if is_malicious and field == "Is Malicious":
                value_item.setForeground(QColor(183, 28, 28))
                value_item.setBackground(QColor(255, 205, 210))

            self.threat_table.setItem(row, 0, field_item)
            self.threat_table.setItem(row, 1, value_item)

        # Load recommendations
        recommendations = threat_info.get('recommendations', [])
        self.recommendations_list.clear()
        if recommendations:
            for rec in recommendations:
                self.recommendations_list.addItem(f"• {rec}")
        else:
            self.recommendations_list.addItem("No specific recommendations")

        # Load indicators
        indicators = threat_info.get('indicators', [])
        self.indicators_list.clear()
        if indicators:
            for ind in indicators:
                # Handle long port lists by adding line breaks if needed
                if ind.startswith('Scanned ports:') and len(ind) > 80:
                    # Split long port lists into multiple lines
                    port_text = ind.replace('Scanned ports: ', '')
                    ports = port_text.split(', ')
                    
                    self.indicators_list.addItem("• Scanned ports:")
                    
                    # Group ports in lines of ~10 ports each
                    port_lines = []
                    current_line = []
                    current_length = 0
                    
                    for port in ports:
                        if current_length + len(port) + 2 > 60:  # 60 chars per line
                            if current_line:
                                port_lines.append(', '.join(current_line))
                            current_line = [port]
                            current_length = len(port)
                        else:
                            current_line.append(port)
                            current_length += len(port) + 2
                    
                    if current_line:
                        port_lines.append(', '.join(current_line))
                    
                    for line in port_lines:
                        self.indicators_list.addItem(f"    {line}")
                else:
                    self.indicators_list.addItem(f"• {ind}")
        else:
            self.indicators_list.addItem("No threat indicators")
