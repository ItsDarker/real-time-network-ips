#!/bin/bash

# Network Packet Analyzer - Run Script

# Check if running as root
if [ "$EUID" -ne 0 ]; then
    echo "=================================="
    echo "Network Packet Analyzer"
    echo "=================================="
    echo ""
    echo "ERROR: This application requires root privileges"
    echo "Please run with sudo:"
    echo ""
    echo "  sudo ./run.sh"
    echo ""
    exit 1
fi

# Check if Python 3 is installed
if ! command -v python3 &> /dev/null; then
    echo "ERROR: Python 3 is not installed"
    echo "Please install Python 3.7 or higher"
    exit 1
fi

# Check if requirements are installed
echo "Checking dependencies..."
python3 -c "import PyQt5" 2>/dev/null
if [ $? -ne 0 ]; then
    echo "Installing dependencies..."
    pip3 install -r requirements.txt
    if [ $? -ne 0 ]; then
        echo "ERROR: Failed to install dependencies"
        exit 1
    fi
fi

echo "Starting Network Packet Analyzer..."
echo ""

# Run the application
python3 main.py

exit 0
