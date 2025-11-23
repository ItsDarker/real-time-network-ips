"""
Network Packet Analyzer - Main Entry Point
"""

import sys
import os
from PyQt5.QtWidgets import QApplication
from PyQt5.QtCore import Qt
from gui.main_window import MainWindow
import sys
import os

# Add security module to path
sys.path.insert(0, os.path.dirname(__file__))
import config

def main():
    """Main application entry point"""
    # Enable high DPI scaling
    QApplication.setAttribute(Qt.AA_EnableHighDpiScaling, True)
    QApplication.setAttribute(Qt.AA_UseHighDpiPixmaps, True)

    # Create application instance
    app = QApplication(sys.argv)
    app.setApplicationName(config.APP_NAME)
    app.setApplicationVersion(config.APP_VERSION)

    # Create and show main window
    main_window = MainWindow()
    main_window.show()

    # Execute application
    sys.exit(app.exec_())

if __name__ == "__main__":
    main()
