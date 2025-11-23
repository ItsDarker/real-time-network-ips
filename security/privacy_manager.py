"""
Privacy Manager - Unified manager for all privacy protection modules
Coordinates between privacy engine, DNS sinkhole, telemetry monitor, etc.
"""

import threading
from .privacy_engine import PrivacyEngine
from .dns_sinkhole import DNSSinkhole
from .telemetry_monitor import TelemetryMonitor
from .web_protection import WebProtection
from .vpn_interceptor import VPNInterceptor

class PrivacyManager:
    """Central manager for all privacy protection features"""
    
    def __init__(self):
        # Initialize core modules
        self.privacy_engine = PrivacyEngine()
        self.dns_sinkhole = DNSSinkhole(self.privacy_engine)
        self.telemetry_monitor = TelemetryMonitor(self.privacy_engine)
        self.web_protection = WebProtection(self.privacy_engine)
        self.vpn_interceptor = VPNInterceptor(self.privacy_engine, self.dns_sinkhole)
        
        self.running = False
        self.lock = threading.Lock()
        
    def start_all(self):
        """Start all privacy protection modules"""
        with self.lock:
            if self.running:
                return
            
            print("Starting Privacy Protection System...")
            
            # Start DNS sinkhole
            try:
                self.dns_sinkhole.start()
            except Exception as e:
                print(f"Warning: DNS sinkhole failed to start: {e}")
            
            # Start telemetry monitor
            try:
                self.telemetry_monitor.start()
            except Exception as e:
                print(f"Warning: Telemetry monitor failed to start: {e}")
            
            # Start VPN interceptor (requires elevated privileges)
            try:
                self.vpn_interceptor.start()
            except Exception as e:
                print(f"Warning: VPN interceptor failed to start: {e}")
                print("Note: VPN interception requires administrator/root privileges")
            
            self.running = True
            print("Privacy Protection System started")
    
    def stop_all(self):
        """Stop all privacy protection modules"""
        with self.lock:
            if not self.running:
                return
            
            print("Stopping Privacy Protection System...")
            
            # Stop VPN interceptor
            try:
                self.vpn_interceptor.stop()
            except Exception as e:
                print(f"Error stopping VPN interceptor: {e}")
            
            # Stop telemetry monitor
            try:
                self.telemetry_monitor.stop()
            except Exception as e:
                print(f"Error stopping telemetry monitor: {e}")
            
            # Stop DNS sinkhole
            try:
                self.dns_sinkhole.stop()
            except Exception as e:
                print(f"Error stopping DNS sinkhole: {e}")
            
            # Save blocklist cache
            try:
                self.privacy_engine.save_blocklists_cache()
            except Exception as e:
                print(f"Error saving blocklist cache: {e}")
            
            self.running = False
            print("Privacy Protection System stopped")
    
    def should_block_domain(self, domain):
        """Check if domain should be blocked"""
        return self.privacy_engine.should_block_domain(domain)
    
    def process_http_request(self, url, headers):
        """
        Process HTTP request for privacy protection
        
        Args:
            url (str): Request URL
            headers (dict): Request headers
            
        Returns:
            tuple: (modified_url, modified_headers, should_block)
        """
        # Strip tracking parameters
        clean_url = self.web_protection.strip_url_tracking_params(url)
        
        # Inject GPC header
        modified_headers = self.web_protection.inject_gpc_header(headers)
        
        # Check if URL should be blocked
        from urllib.parse import urlparse
        parsed = urlparse(url)
        should_block, reason = self.privacy_engine.should_block_domain(parsed.netloc)
        
        return clean_url, modified_headers, should_block
    
    def process_http_response(self, response_headers, response_body):
        """Process HTTP response for privacy protection"""
        return self.web_protection.process_http_response(response_headers, response_body)
    
    def get_combined_stats(self):
        """Get combined statistics from all modules"""
        stats = {
            'privacy_engine': self.privacy_engine.get_stats(),
            'dns_sinkhole': self.dns_sinkhole.get_stats(),
            'telemetry_monitor': self.telemetry_monitor.get_stats(),
            'web_protection': self.web_protection.get_stats(),
            'vpn_interceptor': self.vpn_interceptor.get_stats() if self.vpn_interceptor else {}
        }
        return stats
    
    def update_blocklists(self):
        """Force update of tracker blocklists"""
        self.privacy_engine.update_blocklists_if_needed()
