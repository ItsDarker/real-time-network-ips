"""
Interface Selector - Network Interface Selection Page
"""

from PyQt5.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel,
                             QListWidget, QListWidgetItem, QPushButton,
                             QGroupBox, QMessageBox)
from PyQt5.QtCore import Qt, pyqtSignal
from PyQt5.QtGui import QFont
from network.interface_manager import InterfaceManager


class InterfaceSelector(QWidget):
    """Widget for selecting network interfaces"""

    interface_selected = pyqtSignal(str)
    port_scanner_requested = pyqtSignal()
    privacy_dashboard_requested = pyqtSignal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.interface_manager = InterfaceManager()
        self.init_ui()
        self.load_interfaces()

    def init_ui(self):
        """Initialize the user interface"""
        layout = QVBoxLayout()
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(15)

        # Title
        title = QLabel("Network Packet Analyzer")
        title_font = QFont()
        title_font.setPointSize(24)
        title_font.setBold(True)
        title.setFont(title_font)
        title.setAlignment(Qt.AlignCenter)
        layout.addWidget(title)

        # Subtitle
        subtitle = QLabel("Select a network interface to start capturing packets")
        subtitle_font = QFont()
        subtitle_font.setPointSize(12)
        subtitle.setFont(subtitle_font)
        subtitle.setAlignment(Qt.AlignCenter)
        subtitle.setStyleSheet("color: #666;")
        layout.addWidget(subtitle)

        layout.addSpacing(20)

        # Interface list group
        group = QGroupBox("Available Network Interfaces")
        group_layout = QVBoxLayout()

        self.interface_list = QListWidget()
        self.interface_list.setMinimumHeight(300)
        self.interface_list.itemDoubleClicked.connect(self.on_interface_double_clicked)
        group_layout.addWidget(self.interface_list)

        # Buttons
        button_layout = QHBoxLayout()
        button_layout.addStretch()

        self.refresh_button = QPushButton("Refresh")
        self.refresh_button.setMinimumWidth(100)
        self.refresh_button.clicked.connect(self.load_interfaces)
        button_layout.addWidget(self.refresh_button)

        self.select_button = QPushButton("Select Interface")
        self.select_button.setMinimumWidth(150)
        self.select_button.setEnabled(False)
        self.select_button.clicked.connect(self.on_select_clicked)
        button_layout.addWidget(self.select_button)

        group_layout.addLayout(button_layout)
        group.setLayout(group_layout)
        layout.addWidget(group)

        # Additional features buttons
        features_layout = QHBoxLayout()
        features_layout.addStretch()

        # Port Scanner button
        scanner_button = QPushButton("🔒 Port Scanner & Security Analysis")
        scanner_button.setMinimumWidth(300)
        scanner_button.setMinimumHeight(50)
        scanner_button.setStyleSheet("""
            QPushButton {
                background-color: #FF5722;
                color: white;
                font-weight: bold;
                font-size: 14px;
                border-radius: 5px;
            }
            QPushButton:hover {
                background-color: #E64A19;
            }
        """)
        scanner_button.clicked.connect(self.on_scanner_clicked)
        features_layout.addWidget(scanner_button)
        
        features_layout.addSpacing(20)
        
        # Privacy Dashboard button
        privacy_button = QPushButton("🛡️ Privacy Protection Dashboard")
        privacy_button.setMinimumWidth(300)
        privacy_button.setMinimumHeight(50)
        privacy_button.setStyleSheet("""
            QPushButton {
                background-color: #2196F3;
                color: white;
                font-weight: bold;
                font-size: 14px;
                border-radius: 5px;
            }
            QPushButton:hover {
                background-color: #1976D2;
            }
        """)
        privacy_button.clicked.connect(self.on_privacy_clicked)
        features_layout.addWidget(privacy_button)
        
        features_layout.addStretch()

        layout.addLayout(features_layout)

        layout.addStretch()

        self.setLayout(layout)

        # Connect selection change
        self.interface_list.itemSelectionChanged.connect(self.on_selection_changed)

    def load_interfaces(self):
        """Load and display available network interfaces"""
        self.interface_list.clear()

        try:
            interfaces = self.interface_manager.get_interfaces()

            if not interfaces:
                item = QListWidgetItem("No network interfaces found")
                item.setFlags(Qt.NoItemFlags)
                self.interface_list.addItem(item)
                return

            for iface in interfaces:
                item_text = f"{iface['name']}"
                if iface.get('ip'):
                    item_text += f" - {iface['ip']}"
                if iface.get('description'):
                    item_text += f" ({iface['description']})"

                item = QListWidgetItem(item_text)
                item.setData(Qt.UserRole, iface['name'])
                self.interface_list.addItem(item)

        except Exception as e:
            QMessageBox.critical(
                self,
                "Error",
                f"Failed to load network interfaces:\n{str(e)}"
            )

    def on_selection_changed(self):
        """Handle interface selection change"""
        self.select_button.setEnabled(
            len(self.interface_list.selectedItems()) > 0
        )

    def on_select_clicked(self):
        """Handle select button click"""
        selected_items = self.interface_list.selectedItems()
        if selected_items:
            interface_name = selected_items[0].data(Qt.UserRole)
            self.interface_selected.emit(interface_name)

    def on_interface_double_clicked(self, item):
        """Handle interface double-click"""
        interface_name = item.data(Qt.UserRole)
        if interface_name:
            self.interface_selected.emit(interface_name)

    def on_scanner_clicked(self):
        """Handle port scanner button click"""
        self.port_scanner_requested.emit()
    
    def on_privacy_clicked(self):
        """Handle privacy dashboard button click"""
        self.privacy_dashboard_requested.emit()
