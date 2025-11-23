"""
Threat Packet Viewer - Dialog to display a filtered list of threat packets
"""

from PyQt5.QtWidgets import (QDialog, QVBoxLayout, QTableWidget, QTableWidgetItem,
                             QPushButton, QHBoxLayout, QLabel, QHeaderView)
from PyQt5.QtGui import QFont, QColor
from .packet_details import PacketDetails

class ThreatPacketViewer(QDialog):
    """Dialog to display a filtered list of threat packets"""

    def __init__(self, packets, title, parent=None, packet_capture=None):
        super().__init__(parent)
        self.packets = packets
        self.packet_capture = packet_capture
        self.setWindowTitle(title)
        self.init_ui()
        self.load_packets()

    def init_ui(self):
        """Initialize the user interface"""
        self.setMinimumSize(900, 600)
        layout = QVBoxLayout()
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(10)

        # Title
        title_label = QLabel(self.windowTitle())
        title_font = QFont()
        title_font.setPointSize(14)
        title_font.setBold(True)
        title_label.setFont(title_font)
        layout.addWidget(title_label)

        # Packet table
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

        layout.addWidget(self.packet_table)

        # Close button
        button_layout = QHBoxLayout()
        button_layout.addStretch()
        close_button = QPushButton("Close")
        close_button.setMinimumWidth(100)
        close_button.clicked.connect(self.accept)
        button_layout.addWidget(close_button)
        layout.addLayout(button_layout)

        self.setLayout(layout)

    def load_packets(self):
        """Load packets into the table"""
        for i, packet_data in enumerate(self.packets):
            row = self.packet_table.rowCount()
            self.packet_table.insertRow(row)

            # Packet number
            self.packet_table.setItem(row, 0, QTableWidgetItem(str(i + 1)))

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
            
            # Color code by threat level
            for col in range(7):
                self.packet_table.item(row, col).setBackground(QColor(255, 205, 210))
                self.packet_table.item(row, col).setForeground(QColor(183, 28, 28))


    def show_packet_details(self, index):
        """Show detailed packet information"""
        row = index.row()
        if row < len(self.packets):
            packet_data = self.packets[row]
            dialog = PacketDetails(packet_data, self.packet_capture, self)
            dialog.exec_()
