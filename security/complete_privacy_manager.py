"""
Complete Privacy Manager - Unified manager with all advanced features
Integrates auto-installer, firewall, fingerprinting, enhanced engine, and testing
"""

import threading
import time
from pathlib import Path
from .privacy_engine import PrivacyEngine
from .enhanced_privacy_engine import EnhancedPrivacyEngine
from .dns_sinkhole import DNSSinkhole
from .telemetry_monitor import TelemetryMonitor
from .web_protection import WebProtection
from .vpn_interceptor import VPNInterceptor
from .fingerprint_blocker import FingerprintBlocker
from .firewall_integration import FirewallIntegration
from .auto_installer import AutoInstaller
from .comprehensive_test_suite import ComprehensiveTestSuite

class CompletePrivacyManager:
    """Complete privacy manager with all features integrated"""
    
    def __init__(self, auto_install=True):
        self.lock = threading.Lock()
        self.running = False
        
        # Auto-install dependencies only on first run or if explicitly requested
        self.installer = None
        
        # Check if blocklists already exist (indicates previous installation)
        blocklist_dir = Path("privacy_data/blocklists")
        needs_install = not blocklist_dir.exists() or not any(blocklist_dir.glob("*.txt"))
        
        if auto_install and needs_install:
            print("\n" + "="*60)
            print("  FIRST RUN - DOWNLOADING PRIVACY BLOCKLISTS")
            print("="*60)
            
            self.installer = AutoInstaller()
            install_success = self.installer.install_all()
            
            if not install_success:
                print("\n⚠️  Some components require manual installation")
                print("   System-level features may be limited\n")
        elif auto_install and not needs_install:
            print("\n✓ Using cached blocklists (run with --update to refresh)")
            self.installer = AutoInstaller()  # Create installer instance for later use
        
        # Initialize enhanced privacy engine
        blocklist_dir = None
        if self.installer:
            blocklist_dir = self.installer.blocklists_dir
        
        print("\n" + "="*60)
        print("  INITIALIZING PRIVACY PROTECTION SYSTEM")
        print("="*60 + "\n")
        
        print("[1/7] Loading enhanced privacy engine...")
        try:
            self.privacy_engine = EnhancedPrivacyEngine(blocklist_dir)
            self.privacy_engine.load_all_blocklists()
            print("✓ Enhanced privacy engine loaded")
        except Exception as e:
            print(f"⚠️  Using basic privacy engine: {e}")
            self.privacy_engine = PrivacyEngine()
        
        print("\n[2/7] Initializing fingerprint blocker...")
        self.fingerprint_blocker = FingerprintBlocker()
        print("✓ Fingerprint blocker initialized")
        
        print("\n[3/7] Initializing DNS sinkhole...")
        self.dns_sinkhole = DNSSinkhole(self.privacy_engine)
        print("✓ DNS sinkhole initialized")
        
        print("\n[4/7] Initializing telemetry monitor...")
        self.telemetry_monitor = TelemetryMonitor(self.privacy_engine)
        print("✓ Telemetry monitor initialized")
        
        print("\n[5/7] Initializing web protection...")
        self.web_protection = WebProtection(self.privacy_engine)
        print("✓ Web protection initialized")
        
        print("\n[6/7] Initializing VPN interceptor...")
        self.vpn_interceptor = VPNInterceptor(self.privacy_engine, self.dns_sinkhole)
        print("✓ VPN interceptor initialized")
        
        print("\n[7/7] Initializing firewall integration...")
        try:
            self.firewall = FirewallIntegration()
            print("✓ Firewall integration initialized")
        except Exception as e:
            print(f"⚠️  Firewall integration limited: {e}")
            self.firewall = None
        
        print("\n" + "="*60)
        print("  PRIVACY PROTECTION SYSTEM READY")
        print("="*60 + "\n")
    
    def start_all(self, enable_vpn=False, enable_firewall=False):
        """
        Start all privacy protection modules
        
        Args:
            enable_vpn: Enable VPN interception (requires admin/root)
            enable_firewall: Enable firewall blocking (requires admin/root)
        """
        with self.lock:
            if self.running:
                print("Privacy protection already running")
                return
            
            print("\n" + "="*60)
            print("  STARTING PRIVACY PROTECTION")
            print("="*60 + "\n")
            
            # Start DNS sinkhole
            print("[1/5] Starting DNS sinkhole...")
            try:
                self.dns_sinkhole.start()
                print("✓ DNS sinkhole started")
            except Exception as e:
                print(f"⚠️  DNS sinkhole: {e}")
            
            # Start telemetry monitor
            print("\n[2/5] Starting telemetry monitor...")
            try:
                self.telemetry_monitor.start()
                print("✓ Telemetry monitor started")
            except Exception as e:
                print(f"⚠️  Telemetry monitor: {e}")
            
            # Start VPN interceptor if enabled
            if enable_vpn:
                print("\n[3/5] Starting VPN interceptor...")
                try:
                    self.vpn_interceptor.start()
                    print("✓ VPN interceptor started")
                except Exception as e:
                    print(f"⚠️  VPN interceptor: {e}")
                    print("   Note: VPN requires administrator/root privileges")
            else:
                print("\n[3/5] VPN interceptor disabled (enable with enable_vpn=True)")
            
            # Configure firewall if enabled
            if enable_firewall and self.firewall:
                print("\n[4/5] Configuring firewall...")
                try:
                    # Get top tracker IPs to block
                    tracker_ips = self._resolve_top_trackers()
                    self.firewall.install_blocking_rules(
                        domains=list(self.privacy_engine.blocked_domains)[:100],
                        ips=tracker_ips
                    )
                    print(f"✓ Firewall configured ({len(tracker_ips)} IPs blocked)")
                except Exception as e:
                    print(f"⚠️  Firewall configuration: {e}")
            else:
                print("\n[4/5] Firewall integration disabled")
            
            # Enable fingerprint protection
            print("\n[5/5] Enabling fingerprint protection...")
            self.fingerprint_blocker.enabled = True
            print("✓ Fingerprint protection enabled")
            
            self.running = True
            
            print("\n" + "="*60)
            print("  ✓ PRIVACY PROTECTION ACTIVE")
            print("="*60 + "\n")
    
    def stop_all(self, quick=False):
        """
        Stop all privacy protection modules
        
        Args:
            quick: If True, stop quickly without waiting for cleanup
        """
        with self.lock:
            if not self.running:
                return
            
            if not quick:
                print("\n" + "="*60)
                print("  STOPPING PRIVACY PROTECTION")
                print("="*60 + "\n")
            
            # Use threads to stop services simultaneously for faster shutdown
            stop_threads = []
            
            def stop_vpn():
                try:
                    self.vpn_interceptor.stop()
                    if not quick:
                        print("✓ VPN interceptor stopped")
                except Exception as e:
                    if not quick:
                        print(f"⚠️  VPN interceptor: {e}")
            
            def stop_telemetry():
                try:
                    self.telemetry_monitor.stop()
                    if not quick:
                        print("✓ Telemetry monitor stopped")
                except Exception as e:
                    if not quick:
                        print(f"⚠️  Telemetry monitor: {e}")
            
            def stop_dns():
                try:
                    self.dns_sinkhole.stop()
                    if not quick:
                        print("✓ DNS sinkhole stopped")
                except Exception as e:
                    if not quick:
                        print(f"⚠️  DNS sinkhole: {e}")
            
            def stop_firewall():
                if self.firewall:
                    try:
                        self.firewall.remove_blocking_rules()
                        if not quick:
                            print("✓ Firewall rules removed")
                    except Exception as e:
                        if not quick:
                            print(f"⚠️  Firewall cleanup: {e}")
            
            # Start all stop operations in parallel
            if quick:
                # Quick shutdown - just stop threads without cleanup
                self.vpn_interceptor.running = False
                self.telemetry_monitor.running = False
                self.dns_sinkhole.running = False
            else:
                # Normal shutdown - stop everything properly in parallel
                stop_threads = [
                    threading.Thread(target=stop_vpn, daemon=True),
                    threading.Thread(target=stop_telemetry, daemon=True),
                    threading.Thread(target=stop_dns, daemon=True),
                    threading.Thread(target=stop_firewall, daemon=True)
                ]
                
                for t in stop_threads:
                    t.start()
                
                # Wait for all to complete with timeout
                for t in stop_threads:
                    t.join(timeout=2)
            
            # Save blocklist cache (quick operation)
            if not quick:
                try:
                    self.privacy_engine.save_blocklists_cache()
                    print("✓ Blocklist cache saved")
                except Exception as e:
                    print(f"⚠️  Cache save: {e}")
            
            self.running = False
            
            if not quick:
                print("\n" + "="*60)
                print("  ✓ PRIVACY PROTECTION STOPPED")
                print("="*60 + "\n")
    
    def _resolve_top_trackers(self):
        """Resolve top tracker domains to IPs"""
        import socket
        
        # Get top 50 tracker domains
        top_trackers = list(self.privacy_engine.blocked_domains)[:50]
        resolved_ips = set()
        
        for domain in top_trackers:
            try:
                ip = socket.gethostbyname(domain)
                resolved_ips.add(ip)
            except:
                pass
        
        return resolved_ips
    
    def should_block_domain(self, domain):
        """Check if domain should be blocked"""
        return self.privacy_engine.should_block_domain(domain)
    
    def process_http_request(self, url, headers):
        """
        Process HTTP request with all protections
        
        Args:
            url: Request URL
            headers: Request headers
            
        Returns:
            tuple: (modified_url, modified_headers, should_block, block_reason)
        """
        # Strip tracking parameters
        clean_url = self.web_protection.strip_url_tracking_params(url)
        
        # Inject GPC header
        modified_headers = self.web_protection.inject_gpc_header(headers)
        
        # Check if URL should be blocked
        from urllib.parse import urlparse
        parsed = urlparse(url)
        domain = parsed.netloc
        
        # Check domain blocking
        should_block, reason = self.privacy_engine.should_block_domain(domain)
        
        # Check resource blocking if enhanced engine available
        if hasattr(self.privacy_engine, 'should_block_resource'):
            should_block_res, reason_res, source = self.privacy_engine.should_block_resource(url)
            if should_block_res:
                should_block = True
                reason = f"{reason_res} (Source: {source})"
        
        return clean_url, modified_headers, should_block, reason
    
    def process_http_response(self, response_headers, response_body):
        """
        Process HTTP response with all protections
        
        Args:
            response_headers: Response headers
            response_body: Response body
            
        Returns:
            tuple: (modified_headers, modified_body)
        """
        # Inject protection scripts
        modified_headers, modified_body = self.web_protection.process_http_response(
            response_headers, response_body
        )
        
        # Add fingerprinting protection
        try:
            if b'<head>' in modified_body:
                fingerprint_js = self.fingerprint_blocker.generate_protection_script()
                fingerprint_css = self.fingerprint_blocker.generate_protection_css()
                
                injection = f"""
<script type="text/javascript">
{fingerprint_js}
</script>
<style type="text/css">
{fingerprint_css}
</style>
""".encode('utf-8')
                
                modified_body = modified_body.replace(b'<head>', b'<head>' + injection, 1)
                modified_headers['Content-Length'] = str(len(modified_body))
        except:
            pass
        
        return modified_headers, modified_body
    
    def analyze_script(self, script_url, script_content):
        """
        Analyze script for threats
        
        Args:
            script_url: URL of script
            script_content: Script source code
            
        Returns:
            dict: Analysis results
        """
        results = {
            'should_block': False,
            'reasons': [],
            'threats': []
        }
        
        # Check web protection
        should_block, reason = self.web_protection.should_block_script(script_url)
        if should_block:
            results['should_block'] = True
            results['reasons'].append(reason)
            results['threats'].append('tracking')
        
        # Check fingerprinting
        fp_result = self.fingerprint_blocker.detect_fingerprinting(script_content, 'script')
        if fp_result['detected']:
            results['should_block'] = True
            results['reasons'].append(f"Fingerprinting: {', '.join(fp_result['techniques'])}")
            results['threats'].extend(fp_result['techniques'])
        
        return results
    
    def get_combined_stats(self):
        """Get combined statistics from all modules"""
        stats = {
            'privacy_engine': self.privacy_engine.get_stats(),
            'dns_sinkhole': self.dns_sinkhole.get_stats(),
            'telemetry_monitor': self.telemetry_monitor.get_stats(),
            'web_protection': self.web_protection.get_stats(),
            'fingerprint_blocker': self.fingerprint_blocker.get_stats(),
            'vpn_interceptor': self.vpn_interceptor.get_stats() if self.vpn_interceptor else {},
            'firewall': {'blocked_ips': len(self.firewall.blocked_ips)} if self.firewall else {},
        }
        return stats
    
    def run_comprehensive_tests(self):
        """
        Run comprehensive test suite
        
        Returns:
            dict: Test results
        """
        print("\n" + "="*60)
        print("  RUNNING COMPREHENSIVE TEST SUITE")
        print("="*60 + "\n")
        
        test_suite = ComprehensiveTestSuite(self)
        results = test_suite.run_all_tests()
        
        return results
    
    def update_blocklists(self):
        """Force update of all blocklists"""
        print("Updating blocklists...")
        self.privacy_engine.update_blocklists_if_needed()
        
        if hasattr(self.privacy_engine, 'load_all_blocklists'):
            self.privacy_engine.load_all_blocklists()
        
        self.privacy_engine.save_blocklists_cache()
        print("Blocklists updated successfully")
    
    def get_detailed_report(self):
        """Get detailed privacy protection report"""
        report = {
            'status': 'active' if self.running else 'inactive',
            'statistics': self.get_combined_stats(),
            'blocklist_info': {
                'total_domains': len(self.privacy_engine.blocked_domains),
                'sources': len(self.privacy_engine.tracker_lists),
                'last_update': self.privacy_engine.last_update.isoformat() if self.privacy_engine.last_update else None,
            },
            'protection_features': {
                'dns_sinkhole': self.dns_sinkhole.running,
                'telemetry_monitor': self.telemetry_monitor.running,
                'vpn_interceptor': self.vpn_interceptor.running if self.vpn_interceptor else False,
                'firewall_integration': self.firewall.rules_installed if self.firewall else False,
                'fingerprint_protection': self.fingerprint_blocker.enabled,
            },
            'fingerprinting_report': self.fingerprint_blocker.get_protection_report(),
        }
        return report
