# Network Packet Analyzer with Privacy Protection

A comprehensive network security tool that combines real-time packet analysis, intrusion detection, and privacy protection features. Built with Python and PyQt5, this tool provides enterprise-grade network monitoring with an intuitive graphical interface.

![Version](https://img.shields.io/badge/version-2.0.0-blue)
![Python](https://img.shields.io/badge/python-3.8+-green)
![License](https://img.shields.io/badge/license-MIT-lightgrey)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-lightgrey)

## Features

### Network Analysis
- **Real-time Packet Capture**: Monitor network traffic in real-time using Scapy
- **Protocol Analysis**: Deep inspection of TCP, UDP, ICMP, and other protocols
- **GeoIP Lookup**: Identify geographic location of IP addresses
- **Packet Export**: Export captured packets in multiple formats (TXT, CSV, PCAP)
- **Interface Selection**: Support for multiple network interfaces

### Security & Threat Detection
- **Intrusion Detection System (IDS)**: Detect various attack patterns
- **Port Scan Detection**: Identify SYN scans, stealth scans, and reconnaissance attempts
- **DDoS Detection**: Detect flood attacks and suspicious connection patterns
- **Auto-Blocking**: Automatically block malicious IPs using firewall rules
- **Threat Classification**: Categorize threats by severity (Low, Medium, High, Critical)

### Privacy Protection
- **Tracker Blocking**: Block 500,000+ known tracking domains using comprehensive blocklists
- **DNS Sinkhole**: Intercept and block tracking domains at DNS level
- **Telemetry Monitor**: Detect and block OS/application telemetry
- **Web Protection**: Block ads, malware domains, and malicious websites
- **Cookie Banner Suppression**: Automatically handle cookie consent dialogs
- **Fingerprint Protection**: Detect and block browser fingerprinting attempts
- **Global Privacy Control (GPC)**: Inject privacy preferences into web traffic
- **VPN Leak Detection**: Monitor for VPN connection leaks

### User Interface
- **Modern GUI**: Clean, intuitive PyQt5-based interface
- **Privacy Dashboard**: Comprehensive privacy protection monitoring
- **Real-time Statistics**: Live packet counts, threat levels, and blocked domains
- **Color-coded Threats**: Visual identification of malicious traffic
- **Port Scanner Viewer**: Dedicated view for attack analysis
- **Packet Details**: In-depth packet inspection and analysis

## Screenshots

```
┌─────────────────────────────────────────────────────────┐
│  Network Packet Analyzer + Privacy Protection v2.0.0   │
├─────────────────────────────────────────────────────────┤
│  Interface: [Ethernet]  [Start Capture]  [Stop]        │
│  ┌───────────────────────────────────────────────────┐  │
│  │ 🔴 Port Scan | 192.168.1.100 → 192.168.1.50      │  │
│  │ 🟢 Normal    | 192.168.1.10 → 8.8.8.8            │  │
│  │ 🛡️ Blocked   | tracker.example.com (DNS blocked) │  │
│  └───────────────────────────────────────────────────┘  │
│  Stats: 1,234 packets | 56 threats | 789 blocked       │
└─────────────────────────────────────────────────────────┘
```

## Installation

### Prerequisites

**System Requirements:**
- Python 3.8 or higher
- Windows 10/11 or Linux (Ubuntu 20.04+, Debian 10+, Kali Linux)
- Administrator/root privileges (required for packet capture and firewall features)
- 2GB RAM minimum
- Internet connection (for GeoIP lookups and blocklist updates)

**Windows Additional Requirements:**
- Npcap or WinPcap driver (install Npcap from https://npcap.com/)
- Windows Firewall enabled

**Linux Additional Requirements:**
- libpcap-dev
- iptables (for firewall integration)
- python3-dev

### Step 1: Clone the Repository

```bash
git clone https://github.com/yourusername/network-packet-analyzer.git
cd network-packet-analyzer
```

### Step 2: Install Dependencies

#### On Windows:

```cmd
# Install Python dependencies
pip install -r requirements.txt

# Install Npcap (required for packet capture)
# Download from: https://npcap.com/dist/npcap-1.75.exe
# Run installer with "WinPcap API-compatible Mode" enabled
```

#### On Linux:

```bash
# Install system dependencies
sudo apt-get update
sudo apt-get install python3-pip python3-dev libpcap-dev iptables

# Install Python dependencies
sudo pip3 install -r requirements.txt
```

### Step 3: Verify Installation

Run the setup verification script to ensure all dependencies are installed:

```bash
# Windows
python setup_privacy.py

# Linux
sudo python3 setup_privacy.py
```

This script will check:
- Python version
- Required dependencies
- System privileges
- Optional tools
- Privacy protection configuration

## Usage

### Starting the Application

#### On Windows (Administrator Required):

**Method 1: Using Batch File**
```cmd
# Right-click RUN_AS_ADMIN.bat and select "Run as administrator"
RUN_AS_ADMIN.bat
```

**Method 2: Command Line**
```cmd
# Run Command Prompt as Administrator, then:
python main.py
```

#### On Linux (Root Required):

**Method 1: Using Shell Script**
```bash
sudo ./run.sh
```

**Method 2: Direct Python**
```bash
sudo python3 main.py
```

### Basic Workflow

1. **Select Network Interface**
   - Launch the application
   - Choose your active network interface from the dropdown
   - Click "Start Capture" to begin monitoring

2. **Monitor Traffic**
   - View real-time packet capture in the main window
   - Observe color-coded threat indicators:
     - 🟢 Green: Normal traffic
     - 🟡 Yellow: Suspicious activity
     - 🔴 Red: Detected threat
     - 🛡️ Shield: Blocked traffic

3. **Enable Privacy Protection**
   - Click "🛡️ Privacy Protection Dashboard"
   - Enable desired protection features
   - Monitor blocked trackers and threats in real-time

4. **Review Threats**
   - Click on any packet to view detailed information
   - Use the "Threat Packet Viewer" for attack analysis
   - Review blocked IPs and firewall rules

5. **Export Data**
   - Stop capture when finished
   - Export packets to TXT, CSV, or PCAP format
   - Save logs for later analysis

## Configuration

Edit `config.py` to customize application settings:

### Application Settings
```python
APP_NAME = "Network Packet Analyzer + Privacy Protection"
APP_VERSION = "2.0.0"
WINDOW_WIDTH = 1400
WINDOW_HEIGHT = 900
```

### Packet Capture Settings
```python
MAX_PACKET_BUFFER = 10000        # Maximum packets in memory
PACKET_TIMEOUT = 1               # Capture timeout in seconds
CAPTURE_FILTER = ""              # BPF filter (e.g., "tcp port 80")
```

### Privacy Protection Settings
```python
PRIVACY_ENABLED = True                      # Enable privacy features
PRIVACY_AUTO_START = True                   # Auto-start on launch
PRIVACY_DNS_SINKHOLE_ENABLED = True        # DNS-level blocking
PRIVACY_TELEMETRY_MONITOR_ENABLED = True   # Monitor telemetry
PRIVACY_WEB_PROTECTION_ENABLED = True      # Web tracker blocking
PRIVACY_FINGERPRINT_PROTECTION = True      # Fingerprint detection
```

### Blocklist Configuration
```python
BLOCKLIST_SOURCES = [
    'easyprivacy',           # Privacy-focused blocklist
    'easylist',              # Ad blocking
    'oisd_full',             # Comprehensive tracker list
    'ublock_filters',        # uBlock Origin filters
    # Add or remove sources as needed
]
```

### Threat Detection Settings
```python
# Auto-blocking triggers after 3 ports scanned
# Adjust thresholds in security/threat_detector.py
```

## Advanced Features

### Auto-Blocking Malicious IPs

The application can automatically block detected threats at the firewall level:

**How it works:**
1. Threat detector identifies malicious patterns (port scans, DDoS, etc.)
2. After threshold is met (3 ports for scans), auto-blocker activates
3. Firewall rules are created to block the attacker's IP
4. All future packets from that IP are rejected
5. Blocked packets appear green with 🛡️ indicator

**Manual blocking:**
- Right-click any packet
- Select "Block IP Address"
- Confirm blocking action

**View blocked IPs:**
```bash
# Windows
netsh advfirewall firewall show rule name=all | findstr "PacketAnalyser"

# Linux
sudo iptables -L PacketAnalyser_Block_ -n -v
```

**Unblock an IP:**
```bash
# Windows
netsh advfirewall firewall delete rule name="PacketAnalyser_Block_<IP>_IN"
netsh advfirewall firewall delete rule name="PacketAnalyser_Block_<IP>_OUT"

# Linux
sudo iptables -D PacketAnalyser_Block_ -s <IP> -j DROP
```

### Trusted IPs

Prevent false positives by adding trusted IPs to `trusted_ips.txt`:

```
# One IP per line, comments supported
192.168.1.1         # Router
192.168.1.100       # Testing machine
10.0.0.0/8          # Private network
```

### Custom Blocklists

Add custom domains to block by editing `privacy_data/blocklists/custom.txt`:

```
tracker.example.com
analytics.badsite.com
telemetry.microsoft.com
```

### Command-Line Testing

Test packet capture without GUI:

```bash
# Simple capture test
sudo python3 -c "from network.packet_capture import PacketCapture; pc = PacketCapture(); print(pc.get_interfaces())"

# Run comprehensive tests
sudo python3 tests/verify_implementation.py
```

## Testing

### Test Port Scan Detection

From an external machine (e.g., Kali Linux):

```bash
# Target IP should be the machine running the packet analyzer
nmap -sS 192.168.1.50

# Expected behavior:
# 1. First 3-4 packets appear red (detection phase)
# 2. Console shows "🚨 THREAT DETECTED - AUTO-BLOCKING ATTACKER"
# 3. Subsequent packets appear green with shield icon
# 4. Nmap scan slows down or shows filtered ports
```

### Test Privacy Protection

```bash
# Run privacy protection tests
python tests/test_privacy_protection.py

# Test specific features
python tests/test_single_features.py
```

### Verify Blocking

```bash
# Check if firewall rules were created
# Windows:
netsh advfirewall firewall show rule name=all | findstr "PacketAnalyser"

# Linux:
sudo iptables -L -n -v | grep PacketAnalyser
```

## Troubleshooting

### Common Issues

#### "Permission denied" or "Access denied"
**Solution:** Must run with administrator/root privileges
- Windows: Right-click and "Run as administrator"
- Linux: Use `sudo` command

#### No packets captured
**Solutions:**
1. Verify you selected the correct network interface
2. Check if Npcap (Windows) is installed correctly
3. Ensure interface is active and connected
4. Try disabling antivirus temporarily (Windows)
5. Check promiscuous mode is supported

#### Import errors or missing modules
**Solution:** Reinstall dependencies
```bash
pip install -r requirements.txt --force-reinstall
```

#### Firewall blocking not working
**Solutions:**
1. Verify running with admin/root privileges
2. Ensure firewall service is running:
   - Windows: Check Windows Firewall service
   - Linux: `sudo systemctl status iptables` or `sudo service iptables status`
3. Check if IP is in trusted list
4. Review console output for error messages

#### High CPU usage
**Solutions:**
1. Reduce packet buffer: Set `MAX_PACKET_BUFFER = 5000` in config.py
2. Apply capture filter: Set `CAPTURE_FILTER = "tcp"` to filter protocols
3. Limit display packets: Set `MAX_DISPLAY_PACKETS = 500`

#### Blocklists not loading
**Solutions:**
1. Check internet connection
2. Verify write permissions in `privacy_data/` directory
3. Delete `blocklist_cache.json` to force re-download
4. Check firewall isn't blocking Python internet access

### Debug Mode

Enable detailed logging in `config.py`:

```python
LOG_LEVEL = "DEBUG"
LOG_FILE = "packet_analyzer.log"
```

Then check `packet_analyzer.log` for detailed error messages.

## Architecture

### Project Structure

```
network-packet-analyzer/
├── main.py                 # Application entry point
├── config.py              # Configuration settings
├── requirements.txt       # Python dependencies
├── run.sh                 # Linux launcher script
├── RUN_AS_ADMIN.bat      # Windows launcher script
├── setup_privacy.py       # Setup verification script
│
├── gui/                   # User interface components
│   ├── main_window.py            # Main application window
│   ├── packet_viewer.py          # Packet list view
│   ├── packet_details.py         # Detailed packet inspector
│   ├── privacy_dashboard.py      # Privacy protection dashboard
│   ├── threat_packet_viewer.py   # Threat analysis view
│   ├── port_scanner_viewer.py    # Port scan viewer
│   └── interface_selector.py     # Network interface selector
│
├── network/               # Network capture and analysis
│   ├── packet_capture.py         # Core packet capture engine
│   ├── packet_analyzer.py        # Protocol analysis
│   └── interface_manager.py      # Network interface management
│
├── security/              # Security and privacy features
│   ├── threat_detector.py        # Threat detection engine
│   ├── threat_blocker.py         # IP blocking (basic)
│   ├── enhanced_threat_blocker.py # IP blocking (advanced)
│   ├── privacy_engine.py         # Privacy protection core
│   ├── privacy_manager.py        # Privacy feature coordination
│   ├── dns_sinkhole.py           # DNS-level blocking
│   ├── telemetry_monitor.py      # Telemetry detection
│   ├── web_protection.py         # Web tracker blocking
│   ├── fingerprint_detector.py   # Fingerprint detection
│   ├── vpn_interceptor.py        # VPN leak detection
│   ├── firewall_integration.py   # Firewall management
│   └── port_scanner.py           # Port scanning detection
│
├── models/                # Data models
│   ├── packet_model.py           # Packet data structure
│   └── interface_model.py        # Interface data structure
│
├── utils/                 # Utility functions
│   ├── encryption_detector.py    # Encryption detection
│   ├── geolocation.py            # GeoIP lookups
│   └── file_handler.py           # File export utilities
│
├── privacy_data/          # Privacy protection data
│   └── blocklists/               # Tracker blocklists
│       ├── easyprivacy.txt
│       ├── easylist.txt
│       ├── oisd_full.txt
│       └── ...
│
└── tests/                 # Test suite
    ├── test_capture.py           # Capture tests
    ├── test_privacy_protection.py # Privacy tests
    └── verify_implementation.py   # Integration tests
```

### Key Components

**PacketCapture** (`network/packet_capture.py`)
- Core packet capture using Scapy
- Multi-threaded capture engine
- Packet buffering and filtering
- Integration with threat detection

**ThreatDetector** (`security/threat_detector.py`)
- Port scan detection
- DDoS detection
- Malicious pattern recognition
- Threat scoring and classification

**PrivacyEngine** (`security/privacy_engine.py`)
- Domain blocklist management
- Tracker detection in packets
- Privacy score calculation
- Blocklist updates

**EnhancedThreatBlocker** (`security/enhanced_threat_blocker.py`)
- Cross-platform firewall integration
- Active REJECT mode (sends RST/ICMP)
- Automatic rule cleanup
- Connection termination

## Security Considerations

### Running with Elevated Privileges

This application requires administrator/root privileges for:
- Raw packet capture (libpcap/Npcap)
- Firewall rule modification
- DNS port binding (port 53)
- Network interface manipulation

**Security best practices:**
1. Only run from trusted sources
2. Review code before running with elevated privileges
3. Keep dependencies updated
4. Don't run 24/7 unless necessary
5. Regularly review blocked IPs

### Privacy

This tool:
- Does NOT send captured packets to external servers
- Does NOT collect user data
- Stores all data locally
- Only makes external requests for:
  - GeoIP lookups (configurable)
  - Blocklist updates (privacy-focused sources)

**Disable external requests:**
```python
# In config.py
GEOIP_ENABLED = False
BLOCKLIST_UPDATE_INTERVAL_HOURS = 0  # Manual updates only
```

## Performance Tips

1. **Use capture filters** to reduce packet volume:
   ```python
   CAPTURE_FILTER = "tcp or udp"  # Ignore other protocols
   ```

2. **Limit packet buffer** for low-memory systems:
   ```python
   MAX_PACKET_BUFFER = 5000
   ```

3. **Reduce display refresh rate**:
   ```python
   REFRESH_RATE = 200  # milliseconds (higher = less CPU)
   ```

4. **Disable features you don't need**:
   ```python
   GEOIP_ENABLED = False
   PRIVACY_TELEMETRY_MONITOR_ENABLED = False
   ```

## Contributing

Contributions are welcome! Please follow these guidelines:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

### Development Setup

```bash
# Clone your fork
git clone https://github.com/ItsDarker/real-time-network-ips.git
cd network-packet-analyzer

# Install dependencies
pip install -r requirements.txt

# Run tests
python -m pytest tests/

# Code style
# Follow PEP 8 guidelines
```

## License

This project is licensed under the MIT License - see the LICENSE file for details.

## Acknowledgments

- **Scapy** - Packet manipulation library
- **PyQt5** - GUI framework
- **EasyList/EasyPrivacy** - Privacy blocklists
- **OISD** - Comprehensive domain blocklists
- **uBlock Origin** - Filter lists

## Disclaimer

This tool is for educational and authorized security testing purposes only. Users must:
- Have explicit permission to monitor network traffic
- Comply with applicable laws and regulations
- Use responsibly and ethically
- Not use for malicious purposes

The developers are not responsible for misuse or damage caused by this tool.

## Support

- **Issues**: Report bugs at https://github.com/ItsDarker/real-time-network-ips/issues
- **Documentation**: See docs/ folder for detailed guides
- **Questions**: Open a discussion on GitHub

## Changelog

### Version 2.0.0 (Current)
- Added comprehensive privacy protection features
- Implemented enhanced threat blocking with REJECT mode
- Added auto-blocking for detected threats
- Introduced privacy dashboard
- Improved port scan detection (3-port threshold)
- Added visual feedback for blocked packets
- Cross-platform firewall integration
- 500,000+ tracker domains blocked
- GPC (Global Privacy Control) support
- Cookie banner suppression
- Browser fingerprint detection

### Version 1.0.0
- Initial release
- Basic packet capture and analysis
- Simple threat detection
- PyQt5 GUI interface

## Roadmap

Future features planned:
- [ ] Machine learning-based threat detection
- [ ] Integration with SIEM systems
- [ ] Custom protocol dissectors
- [ ] Mobile app for remote monitoring
- [ ] Encrypted traffic analysis (with SSL/TLS inspection)
- [ ] Network topology mapping
- [ ] Bandwidth monitoring per application
- [ ] Custom alert rules engine
- [ ] Export to more formats (JSON, XML)
- [ ] Cloud backup for logs
