"""
Configuration file for Network Packet Analyzer
"""

# Application Settings
APP_NAME = "Network Packet Analyzer + Privacy Protection"
APP_VERSION = "2.0.0"
WINDOW_WIDTH = 1400
WINDOW_HEIGHT = 900

# Packet Capture Settings
MAX_PACKET_BUFFER = 10000
PACKET_TIMEOUT = 1
CAPTURE_FILTER = ""

# File Export Settings
EXPORT_DIR = "captures"
DEFAULT_EXPORT_FORMAT = "txt"

# UI Settings
REFRESH_RATE = 100  # milliseconds
MAX_DISPLAY_PACKETS = 1000

# GeoIP Settings
GEOIP_ENABLED = True
GEOIP_API_URL = "http://ip-api.com/json/{}"

# Logging
LOG_LEVEL = "INFO"
LOG_FILE = "packet_analyzer.log"

# Privacy Protection Settings
PRIVACY_ENABLED = True
PRIVACY_AUTO_START = True
PRIVACY_VPN_ENABLED = False  # Requires admin/root privileges
PRIVACY_FIREWALL_ENABLED = False  # Requires admin/root privileges
PRIVACY_DNS_SINKHOLE_ENABLED = True
PRIVACY_TELEMETRY_MONITOR_ENABLED = True
PRIVACY_WEB_PROTECTION_ENABLED = True
PRIVACY_GPC_ENABLED = True
PRIVACY_COOKIE_BANNER_SUPPRESSION = True
PRIVACY_FINGERPRINT_PROTECTION = True
PRIVACY_AUTO_INSTALL = True  # Automatically install dependencies

# Privacy Blocklist Settings
BLOCKLIST_UPDATE_INTERVAL_HOURS = 24
BLOCKLIST_CACHE_FILE = "blocklist_cache.json"
BLOCKLIST_SOURCES = [
    'easyprivacy',
    'easylist',
    'duckduckgo',
    'oisd_basic',
    'oisd_full',
    'fanboy_annoyance',
    'fanboy_cookiemonster',
    'ublock_filters',
    'ublock_privacy',
    'ublock_badware'
]

# DNS Sinkhole Settings
DNS_SINKHOLE_LISTEN_PORT = 5353
DNS_SINKHOLE_IP = "0.0.0.0"
DNS_UPSTREAM = "8.8.8.8"

# Telemetry Monitor Settings
TELEMETRY_MAX_CONNECTIONS_PER_MINUTE = 50
TELEMETRY_SCAN_INTERVAL_SECONDS = 5

# Firewall Settings
FIREWALL_MAX_BLOCKED_IPS = 100
FIREWALL_AUTO_BLOCK_TRACKERS = True

# Testing Settings
AUTO_RUN_TESTS = False  # Run tests on startup
TEST_ON_STARTUP = False
