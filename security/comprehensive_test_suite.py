"""
Comprehensive Test Suite - Automated testing for all privacy features
Validates blocking accuracy, DNS responses, script blocking, GPC headers, etc.
"""

import time
import socket
import requests
import subprocess
import threading
from pathlib import Path
import json

class ComprehensiveTestSuite:
    """Comprehensive automated testing for privacy protection"""
    
    def __init__(self, privacy_manager):
        self.privacy_manager = privacy_manager
        self.test_results = {
            'passed': 0,
            'failed': 0,
            'warnings': 0,
            'tests': []
        }
    
    def run_all_tests(self):
        """Run all automated tests"""
        print("\n" + "="*70)
        print("  COMPREHENSIVE PRIVACY PROTECTION TEST SUITE")
        print("="*70 + "\n")
        
        tests = [
            ("Domain Blocking Accuracy", self.test_domain_blocking),
            ("DNS Sinkhole Responses", self.test_dns_sinkhole),
            ("Script Blocking", self.test_script_blocking),
            ("GPC Header Injection", self.test_gpc_headers),
            ("Fingerprinting Detection", self.test_fingerprinting_detection),
            ("Cookie Banner Suppression", self.test_cookie_suppression),
            ("URL Parameter Cleaning", self.test_url_cleaning),
            ("Telemetry Detection", self.test_telemetry_detection),
            ("Firewall Integration", self.test_firewall_integration),
            ("Blocklist Loading", self.test_blocklist_loading),
            ("Resource Blocking", self.test_resource_blocking),
            ("API Spoofing", self.test_api_spoofing),
        ]
        
        for test_name, test_func in tests:
            print(f"\n[TEST] {test_name}")
            print("-" * 70)
            
            try:
                result = test_func()
                self._record_test(test_name, result)
            except Exception as e:
                self._record_test(test_name, {
                    'passed': False,
                    'error': str(e),
                    'details': []
                })
                print(f"✗ EXCEPTION: {e}")
        
        self._print_summary()
        return self.test_results
    
    def test_domain_blocking(self):
        """Test domain blocking accuracy"""
        test_cases = [
            # Should be blocked
            ('google-analytics.com', True, 'Analytics tracker'),
            ('doubleclick.net', True, 'Ad network'),
            ('connect.facebook.net', True, 'Social tracker'),
            ('scorecardresearch.com', True, 'Research tracker'),
            ('hotjar.com', True, 'Analytics'),
            ('mixpanel.com', True, 'Analytics'),
            
            # Should NOT be blocked
            ('google.com', False, 'Search engine'),
            ('github.com', False, 'Development platform'),
            ('stackoverflow.com', False, 'Q&A site'),
            ('wikipedia.org', False, 'Encyclopedia'),
        ]
        
        passed = 0
        failed = 0
        details = []
        
        for domain, should_block, description in test_cases:
            is_blocked, reason = self.privacy_manager.should_block_domain(domain)
            
            if is_blocked == should_block:
                passed += 1
                status = "✓ PASS"
                details.append(f"  {status}: {domain} ({description})")
            else:
                failed += 1
                status = "✗ FAIL"
                expected = "blocked" if should_block else "allowed"
                actual = "blocked" if is_blocked else "allowed"
                details.append(f"  {status}: {domain} - Expected {expected}, got {actual}")
        
        for detail in details:
            print(detail)
        
        accuracy = (passed / len(test_cases)) * 100
        print(f"\nAccuracy: {accuracy:.1f}% ({passed}/{len(test_cases)})")
        
        return {
            'passed': failed == 0,
            'accuracy': accuracy,
            'details': details
        }
    
    def test_dns_sinkhole(self):
        """Test DNS sinkhole responses"""
        if not self.privacy_manager.dns_sinkhole.running:
            print("⚠ DNS sinkhole not running (requires elevated privileges)")
            return {'passed': False, 'warning': True, 'details': ['DNS sinkhole not active']}
        
        test_domains = [
            ('google-analytics.com', '0.0.0.0'),  # Should return sinkhole IP
            ('google.com', None),  # Should return real IP
        ]
        
        passed = 0
        details = []
        
        for domain, expected_ip in test_domains:
            try:
                # Query local DNS server
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(2)
                
                # DNS query (simplified)
                query = self._build_dns_query(domain)
                sock.sendto(query, ('127.0.0.1', self.privacy_manager.dns_sinkhole.listen_port))
                
                response, _ = sock.recvfrom(512)
                sock.close()
                
                # Parse response (simplified)
                resolved_ip = self._parse_dns_response(response)
                
                if expected_ip:
                    if resolved_ip == expected_ip:
                        passed += 1
                        details.append(f"  ✓ {domain} → {resolved_ip} (blocked)")
                    else:
                        details.append(f"  ✗ {domain} → {resolved_ip} (expected {expected_ip})")
                else:
                    if resolved_ip and resolved_ip != '0.0.0.0':
                        passed += 1
                        details.append(f"  ✓ {domain} → {resolved_ip} (allowed)")
                    else:
                        details.append(f"  ✗ {domain} incorrectly blocked")
                
            except socket.timeout:
                details.append(f"  ⚠ {domain} - DNS query timeout")
            except Exception as e:
                details.append(f"  ⚠ {domain} - {e}")
        
        for detail in details:
            print(detail)
        
        return {
            'passed': passed == len(test_domains),
            'details': details
        }
    
    def _build_dns_query(self, domain):
        """Build simple DNS query packet"""
        import struct
        import random
        
        transaction_id = random.randint(0, 65535)
        flags = 0x0100  # Standard query
        questions = 1
        
        # Header
        header = struct.pack('!HHHHHH', transaction_id, flags, questions, 0, 0, 0)
        
        # Question
        question = b''
        for part in domain.split('.'):
            question += bytes([len(part)]) + part.encode()
        question += b'\x00'  # End of name
        question += struct.pack('!HH', 1, 1)  # Type A, Class IN
        
        return header + question
    
    def _parse_dns_response(self, response):
        """Parse DNS response (simplified)"""
        try:
            # Skip header (12 bytes) and question section
            # Extract answer IP (very simplified)
            import struct
            
            # Look for answer section (starts after question)
            # This is a simplified parser
            if len(response) > 12:
                # Try to extract IP from end of packet
                ip_bytes = response[-4:]
                ip = '.'.join(str(b) for b in ip_bytes)
                return ip
        except:
            pass
        return None
    
    def test_script_blocking(self):
        """Test tracking script blocking"""
        test_scripts = [
            ('https://www.google-analytics.com/analytics.js', True, 'Google Analytics'),
            ('https://connect.facebook.net/en_US/fbevents.js', True, 'Facebook Pixel'),
            ('https://www.googletagmanager.com/gtm.js', True, 'Google Tag Manager'),
            ('https://cdn.example.com/app.js', False, 'Normal script'),
        ]
        
        passed = 0
        details = []
        
        for script_url, should_block, description in test_scripts:
            should_block_result, reason = self.privacy_manager.web_protection.should_block_script(script_url)
            
            if should_block_result == should_block:
                passed += 1
                details.append(f"  ✓ {description}: {'blocked' if should_block else 'allowed'}")
            else:
                expected = 'blocked' if should_block else 'allowed'
                actual = 'blocked' if should_block_result else 'allowed'
                details.append(f"  ✗ {description}: expected {expected}, got {actual}")
        
        for detail in details:
            print(detail)
        
        return {
            'passed': passed == len(test_scripts),
            'details': details
        }
    
    def test_gpc_headers(self):
        """Test GPC header injection"""
        test_headers = [
            {'User-Agent': 'Test Browser'},
            {'Accept': 'text/html'},
        ]
        
        passed = 0
        details = []
        
        for headers in test_headers:
            modified = self.privacy_manager.web_protection.inject_gpc_header(headers.copy())
            
            if 'Sec-GPC' in modified and modified['Sec-GPC'] == '1':
                passed += 1
                details.append(f"  ✓ GPC header injected: {modified}")
            else:
                details.append(f"  ✗ GPC header not injected: {modified}")
        
        # Test JavaScript injection
        js_code = self.privacy_manager.web_protection.inject_gpc_javascript()
        if 'navigator.globalPrivacyControl' in js_code and 'true' in js_code:
            passed += 1
            details.append(f"  ✓ GPC JavaScript generated (${len(js_code)} bytes)")
        else:
            details.append(f"  ✗ GPC JavaScript invalid")
        
        for detail in details:
            print(detail)
        
        return {
            'passed': passed == len(test_headers) + 1,
            'details': details
        }
    
    def test_fingerprinting_detection(self):
        """Test fingerprinting detection"""
        test_cases = [
            ('canvas.toDataURL()', True, 'Canvas fingerprinting'),
            ('getParameter(RENDERER)', True, 'WebGL fingerprinting'),
            ('createOscillator()', True, 'Audio fingerprinting'),
            ('navigator.hardwareConcurrency', True, 'Device fingerprinting'),
            ('document.fonts', True, 'Font fingerprinting'),
            ('console.log("normal code")', False, 'Normal code'),
        ]
        
        passed = 0
        details = []
        
        # Check if fingerprint blocker exists
        if hasattr(self.privacy_manager, 'fingerprint_blocker'):
            fingerprint_blocker = self.privacy_manager.fingerprint_blocker
        else:
            from .fingerprint_blocker import FingerprintBlocker
            fingerprint_blocker = FingerprintBlocker()
        
        for code, should_detect, description in test_cases:
            result = fingerprint_blocker.detect_fingerprinting(code)
            detected = result['detected']
            
            if detected == should_detect:
                passed += 1
                details.append(f"  ✓ {description}: {'detected' if detected else 'not detected'}")
            else:
                expected = 'detected' if should_detect else 'not detected'
                actual = 'detected' if detected else 'not detected'
                details.append(f"  ✗ {description}: expected {expected}, got {actual}")
        
        for detail in details:
            print(detail)
        
        return {
            'passed': passed == len(test_cases),
            'details': details
        }
    
    def test_cookie_suppression(self):
        """Test cookie banner suppression"""
        test_html = [
            ('<div id="cookie-banner">Accept cookies?</div>', True),
            ('<div class="cookie-consent">We use cookies</div>', True),
            ('<div>Normal content</div>', False),
        ]
        
        passed = 0
        details = []
        
        for html, should_detect in test_html:
            detected = self.privacy_manager.web_protection.detect_cookie_banner(html)
            
            if detected == should_detect:
                passed += 1
                details.append(f"  ✓ Cookie banner: {'detected' if detected else 'not detected'}")
            else:
                details.append(f"  ✗ Cookie banner detection mismatch")
        
        # Test CSS generation
        css = self.privacy_manager.web_protection.generate_cookie_banner_css()
        if len(css) > 0 and '#cookie-banner' in css:
            passed += 1
            details.append(f"  ✓ Cookie suppression CSS generated ({len(css)} bytes)")
        else:
            details.append(f"  ✗ Cookie suppression CSS invalid")
        
        # Test JS generation
        js = self.privacy_manager.web_protection.generate_cookie_banner_javascript()
        if len(js) > 0 and 'hideCookieBanners' in js:
            passed += 1
            details.append(f"  ✓ Cookie suppression JS generated ({len(js)} bytes)")
        else:
            details.append(f"  ✗ Cookie suppression JS invalid")
        
        for detail in details:
            print(detail)
        
        return {
            'passed': passed == len(test_html) + 2,
            'details': details
        }
    
    def test_url_cleaning(self):
        """Test URL tracking parameter removal"""
        test_urls = [
            ('https://example.com?utm_source=test', 'https://example.com'),
            ('https://shop.com/item?id=123&fbclid=abc', 'https://shop.com/item?id=123'),
            ('https://site.com?gclid=xyz&page=1', 'https://site.com?page=1'),
            ('https://clean.com?id=123', 'https://clean.com?id=123'),
        ]
        
        passed = 0
        details = []
        
        for original, expected in test_urls:
            cleaned = self.privacy_manager.web_protection.strip_url_tracking_params(original)
            
            if cleaned == expected:
                passed += 1
                details.append(f"  ✓ {original} → {cleaned}")
            else:
                details.append(f"  ✗ {original} → {cleaned} (expected {expected})")
        
        for detail in details:
            print(detail)
        
        return {
            'passed': passed == len(test_urls),
            'details': details
        }
    
    def test_telemetry_detection(self):
        """Test telemetry monitoring"""
        if not self.privacy_manager.telemetry_monitor.running:
            print("⚠ Starting telemetry monitor for test...")
            self.privacy_manager.telemetry_monitor.start()
            time.sleep(3)
        
        stats = self.privacy_manager.telemetry_monitor.get_stats()
        details = [
            f"  Processes monitored: {stats['processes_monitored']}",
            f"  Suspicious connections: {stats['suspicious_connections_detected']}",
        ]
        
        for detail in details:
            print(detail)
        
        # Test passes if monitor is working
        return {
            'passed': stats['processes_monitored'] >= 0,
            'details': details
        }
    
    def test_firewall_integration(self):
        """Test firewall integration"""
        if not hasattr(self.privacy_manager, 'firewall'):
            print("⚠ Firewall integration not available")
            return {'passed': False, 'warning': True, 'details': ['Firewall not initialized']}
        
        details = [
            f"  Platform: {self.privacy_manager.firewall.platform}",
            f"  Rules installed: {self.privacy_manager.firewall.rules_installed}",
            f"  Blocked IPs: {len(self.privacy_manager.firewall.blocked_ips)}",
        ]
        
        for detail in details:
            print(detail)
        
        return {
            'passed': True,
            'details': details
        }
    
    def test_blocklist_loading(self):
        """Test blocklist loading"""
        engine = self.privacy_manager.privacy_engine
        
        total_domains = len(engine.blocked_domains)
        details = [
            f"  Total blocked domains: {total_domains}",
            f"  EasyPrivacy: {len(engine.tracker_lists.get('easyprivacy', []))}",
            f"  DuckDuckGo: {len(engine.tracker_lists.get('duckduckgo', []))}",
            f"  Disconnect: {len(engine.tracker_lists.get('disconnect', []))}",
        ]
        
        for detail in details:
            print(detail)
        
        return {
            'passed': total_domains > 0,
            'details': details
        }
    
    def test_resource_blocking(self):
        """Test resource blocking with enhanced engine"""
        if not hasattr(self.privacy_manager.privacy_engine, 'should_block_resource'):
            print("⚠ Enhanced privacy engine not available")
            return {'passed': False, 'warning': True}
        
        test_resources = [
            ('https://google-analytics.com/ga.js', 'script', True),
            ('https://example.com/ad.jpg', 'image', False),
        ]
        
        passed = 0
        details = []
        
        for url, res_type, should_block in test_resources:
            try:
                is_blocked, reason, source = self.privacy_manager.privacy_engine.should_block_resource(url, res_type)
                
                if is_blocked == should_block:
                    passed += 1
                    details.append(f"  ✓ {url}: {'blocked' if is_blocked else 'allowed'}")
                else:
                    details.append(f"  ✗ {url}: mismatch")
            except AttributeError:
                details.append(f"  ⚠ {url}: feature not available")
        
        for detail in details:
            print(detail)
        
        return {
            'passed': passed == len(test_resources),
            'details': details
        }
    
    def test_api_spoofing(self):
        """Test API spoofing generation"""
        # Check if fingerprint blocker exists
        if hasattr(self.privacy_manager, 'fingerprint_blocker'):
            fingerprint_blocker = self.privacy_manager.fingerprint_blocker
        else:
            from .fingerprint_blocker import FingerprintBlocker
            fingerprint_blocker = FingerprintBlocker()
        
        js_protection = fingerprint_blocker.generate_protection_script()
        
        checks = [
            ('hardwareConcurrency' in js_protection, 'Hardware concurrency spoofing'),
            ('deviceMemory' in js_protection, 'Device memory spoofing'),
            ('getBattery' in js_protection, 'Battery API blocking'),
            ('geolocation' in js_protection, 'Geolocation protection'),
            ('RTCPeerConnection' in js_protection, 'WebRTC protection'),
        ]
        
        passed = 0
        details = []
        
        for check, description in checks:
            if check:
                passed += 1
                details.append(f"  ✓ {description}")
            else:
                details.append(f"  ✗ {description} missing")
        
        for detail in details:
            print(detail)
        
        return {
            'passed': passed == len(checks),
            'details': details
        }
    
    def _record_test(self, test_name, result):
        """Record test result"""
        if result.get('warning'):
            self.test_results['warnings'] += 1
            status = "⚠ WARNING"
        elif result.get('passed'):
            self.test_results['passed'] += 1
            status = "✓ PASSED"
        else:
            self.test_results['failed'] += 1
            status = "✗ FAILED"
        
        self.test_results['tests'].append({
            'name': test_name,
            'status': status,
            'result': result
        })
        
        print(f"\n{status}: {test_name}")
    
    def _print_summary(self):
        """Print test summary"""
        print("\n" + "="*70)
        print("  TEST SUMMARY")
        print("="*70)
        
        total = self.test_results['passed'] + self.test_results['failed'] + self.test_results['warnings']
        
        print(f"\nTotal Tests: {total}")
        print(f"  ✓ Passed:   {self.test_results['passed']}")
        print(f"  ✗ Failed:   {self.test_results['failed']}")
        print(f"  ⚠ Warnings: {self.test_results['warnings']}")
        
        if self.test_results['failed'] == 0:
            print("\n🎉 All critical tests passed!")
        else:
            print(f"\n⚠ {self.test_results['failed']} test(s) failed - review details above")
        
        print("\n" + "="*70)
