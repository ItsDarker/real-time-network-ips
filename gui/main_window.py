"""
Main Window - Network Packet Analyzer
"""

from PyQt5.QtWidgets import (QMainWindow, QStackedWidget, QStatusBar,
                             QMessageBox)
from PyQt5.QtCore import Qt
from PyQt5.QtGui import QIcon
import config
from .interface_selector import InterfaceSelector
from .packet_viewer import PacketViewer
from .port_scanner_viewer import PortScannerViewer
from .privacy_dashboard import PrivacyDashboard
from .enhanced_privacy_dashboard import EnhancedPrivacyDashboard
try:
    from security.complete_privacy_manager import CompletePrivacyManager
    ENHANCED_PRIVACY_AVAILABLE = True
except ImportError:
    from security.privacy_manager import PrivacyManager
    ENHANCED_PRIVACY_AVAILABLE = False
    print("⚠️  Enhanced privacy features not available - using basic mode")


class MainWindow(QMainWindow):
    """Main application window"""

    def __init__(self):
        super().__init__()
        
        # Initialize privacy manager (enhanced if available)
        if ENHANCED_PRIVACY_AVAILABLE:
            # Auto-install only on first run
            self.privacy_manager = CompletePrivacyManager(auto_install=True)
            self.enhanced_privacy = True
        else:
            self.privacy_manager = PrivacyManager()
            self.enhanced_privacy = False
        
        self.init_ui()
        
        # Auto-start privacy protection if enabled
        if config.PRIVACY_ENABLED and config.PRIVACY_AUTO_START:
            try:
                # Start with appropriate options based on mode
                if self.enhanced_privacy:
                    # Enhanced mode - check config for VPN/firewall
                    enable_vpn = getattr(config, 'PRIVACY_VPN_ENABLED', False)
                    enable_firewall = getattr(config, 'PRIVACY_FIREWALL_ENABLED', False)
                    self.privacy_manager.start_all(
                        enable_vpn=enable_vpn,
                        enable_firewall=enable_firewall
                    )
                else:
                    # Basic mode
                    self.privacy_manager.start_all()
                
                self.status_bar.showMessage("🛡️ Privacy Protection Active")
                print("\n✓ Privacy protection started successfully")
            except Exception as e:
                print(f"⚠️  Error starting privacy protection: {e}")
                self.status_bar.showMessage("Privacy Protection - Limited Mode")

    def init_ui(self):
        """Initialize the user interface"""
        self.setWindowTitle(f"{config.APP_NAME} v{config.APP_VERSION}")
        self.setGeometry(100, 100, config.WINDOW_WIDTH, config.WINDOW_HEIGHT)

        # Create stacked widget for page navigation
        self.stacked_widget = QStackedWidget()
        self.setCentralWidget(self.stacked_widget)

        # Create pages
        self.interface_selector = InterfaceSelector(self)
        self.packet_viewer = PacketViewer(self, privacy_manager=self.privacy_manager)
        self.port_scanner_viewer = PortScannerViewer(self)
        # Use enhanced dashboard if available
        if self.enhanced_privacy:
            self.privacy_dashboard = EnhancedPrivacyDashboard(
                self.privacy_manager,
                self
            )
        else:
            self.privacy_dashboard = PrivacyDashboard(
                self.privacy_manager.privacy_engine,
                self.privacy_manager.dns_sinkhole,
                self.privacy_manager.telemetry_monitor,
                self.privacy_manager.web_protection,
                self.privacy_manager.vpn_interceptor,
                self
            )

        # Add pages to stack
        self.stacked_widget.addWidget(self.interface_selector)
        self.stacked_widget.addWidget(self.packet_viewer)
        self.stacked_widget.addWidget(self.port_scanner_viewer)
        self.stacked_widget.addWidget(self.privacy_dashboard)

        # Connect signals
        self.interface_selector.interface_selected.connect(self.on_interface_selected)
        self.interface_selector.port_scanner_requested.connect(self.go_to_port_scanner)
        self.interface_selector.privacy_dashboard_requested.connect(self.go_to_privacy_dashboard)
        self.packet_viewer.back_requested.connect(self.go_to_interface_selector)
        self.port_scanner_viewer.back_requested.connect(self.go_to_interface_selector)
        self.privacy_dashboard.back_requested.connect(self.go_to_interface_selector)

        # Create status bar
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.status_bar.showMessage("Ready")

        # Show interface selector by default
        self.stacked_widget.setCurrentWidget(self.interface_selector)

    def on_interface_selected(self, interface_name):
        """Handle interface selection"""
        self.status_bar.showMessage(f"Selected interface: {interface_name}")
        self.packet_viewer.set_interface(interface_name)
        self.stacked_widget.setCurrentWidget(self.packet_viewer)

    def go_to_interface_selector(self):
        """Return to interface selector page"""
        self.packet_viewer.stop_capture()
        self.stacked_widget.setCurrentWidget(self.interface_selector)
        self.status_bar.showMessage("Ready")

    def go_to_port_scanner(self):
        """Navigate to port scanner page"""
        self.stacked_widget.setCurrentWidget(self.port_scanner_viewer)
        self.status_bar.showMessage("Port Scanner")
    
    def go_to_privacy_dashboard(self):
        """Navigate to privacy dashboard page"""
        self.stacked_widget.setCurrentWidget(self.privacy_dashboard)
        self.status_bar.showMessage("Privacy Protection Dashboard")

    def closeEvent(self, event):
        """Handle window close event"""
        reply = QMessageBox.question(
            self,
            'Confirm Exit',
            'Are you sure you want to exit?\n\nAll firewall rules created by this application will be removed.',
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No
        )

        if reply == QMessageBox.Yes:
            # Stop any active captures
            self.packet_viewer.stop_capture()

            # Clean up all firewall rules
            print("\n" + "="*60)
            print("🧹 Cleaning up firewall rules...")
            print("="*60)
            try:
                if self.packet_viewer.packet_capture:
                    self.packet_viewer.packet_capture.unblock_all_ips()
            except Exception as e:
                print(f"⚠️  Error cleaning up firewall rules: {e}")

            # Stop privacy protection quickly (parallel shutdown)
            try:
                if hasattr(self.privacy_manager, 'stop_all'):
                    # Use quick=True for fast shutdown
                    self.privacy_manager.stop_all(quick=True)
            except Exception as e:
                print(f"Error stopping privacy protection: {e}")

            print("="*60)
            print("✅ Application cleanup complete")
            print("="*60 + "\n")

            event.accept()
        else:
            event.ignore()
