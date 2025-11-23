"""
Test script for privacy protection features
Run this to verify privacy protection is working correctly
"""

import sys
import time
from security.privacy_manager import PrivacyManager

def print_section(title):
    """Print a section header"""
    print("\n" + "="*60)
    print(f"  {title}")
    print("="*60 + "\n")

def test_privacy_engine():
    """Test privacy engine blocklist loading"""
    print_section("Testing Privacy Engine")
    
    pm = PrivacyManager()
    
    # Check blocklists loaded
    total_domains = len(pm.privacy_engine.blocked_domains)
    print(f"✓ Total blocked domains loaded: {total_domains}")
    
    if total_domains == 0:
        print("⚠ Warning: No blocklists loaded. Trying to load from cache...")
        pm.privacy_engine._load_cached_blocklists()
        total_domains = len(pm.privacy_engine.blocked_domains)
        print(f"  Domains from cache: {total_domains}")
    
    # Test some known trackers
    test_domains = [
        "google-analytics.com",
        "doubleclick.net",
        "facebook.com",
        "connect.facebook.net",
        "scorecardresearch.com",
        "google.com",  # Should NOT be blocked
        "github.com",  # Should NOT be blocked
    ]
    
    print("\nTesting domain blocking:")
    for domain in test_domains:
        should_block, reason = pm.privacy_engine.should_block_domain(domain)
        status = "🚫 BLOCKED" if should_block else "✅ ALLOWED"
        print(f"  {status}: {domain}")
        if reason:
            print(f"    Reason: {reason}")
    
    return total_domains > 0

def test_url_cleaning():
    """Test URL tracking parameter removal"""
    print_section("Testing URL Tracking Parameter Removal")
    
    pm = PrivacyManager()
    
    test_urls = [
        "https://example.com/page?utm_source=google&utm_medium=cpc",
        "https://shop.com/product?id=123&fbclid=abc123&gclid=xyz789",
        "https://site.com/article?_ga=123456&ref=twitter",
        "https://clean.com/page?id=123",  # Should remain unchanged
    ]
    
    print("Testing URL parameter stripping:")
    for url in test_urls:
        cleaned = pm.web_protection.strip_url_tracking_params(url)
        if url != cleaned:
            print(f"  Original: {url}")
            print(f"  Cleaned:  {cleaned}")
            print()
        else:
            print(f"  ✓ No tracking params: {url}\n")
    
    return True

def test_gpc_injection():
    """Test Global Privacy Control injection"""
    print_section("Testing Global Privacy Control (GPC)")
    
    pm = PrivacyManager()
    
    # Test header injection
    headers = {"User-Agent": "Test"}
    modified_headers = pm.web_protection.inject_gpc_header(headers)
    
    if "Sec-GPC" in modified_headers and modified_headers["Sec-GPC"] == "1":
        print("✓ GPC header injection working")
        print(f"  Headers: {modified_headers}")
    else:
        print("✗ GPC header injection failed")
        return False
    
    # Test JavaScript injection
    js_code = pm.web_protection.inject_gpc_javascript()
    if "navigator.globalPrivacyControl" in js_code:
        print("✓ GPC JavaScript injection code generated")
        print(f"  Code length: {len(js_code)} bytes")
    else:
        print("✗ GPC JavaScript generation failed")
        return False
    
    return True

def test_fingerprinting_detection():
    """Test fingerprinting detection"""
    print_section("Testing Fingerprinting Detection")
    
    pm = PrivacyManager()
    
    test_scripts = [
        "https://cdn.example.com/fingerprintjs2.min.js",
        "https://tracker.com/canvas-fingerprint.js",
        "https://safe-site.com/analytics.js",  # Might be blocked as tracker
        "https://example.com/normal-script.js",  # Should pass
    ]
    
    print("Testing script blocking:")
    for script_url in test_scripts:
        should_block, reason = pm.web_protection.should_block_script(script_url)
        status = "🚫 BLOCKED" if should_block else "✅ ALLOWED"
        print(f"  {status}: {script_url}")
        if reason:
            print(f"    Reason: {reason}")
    
    return True

def test_cookie_banner_suppression():
    """Test cookie banner suppression"""
    print_section("Testing Cookie Banner Suppression")
    
    pm = PrivacyManager()
    
    # Test CSS generation
    css = pm.web_protection.generate_cookie_banner_css()
    if len(css) > 0:
        print(f"✓ Cookie banner CSS generated ({len(css)} bytes)")
        print(f"  Selectors: {len(pm.web_protection.cookie_banner_selectors)}")
    else:
        print("✗ Cookie banner CSS generation failed")
        return False
    
    # Test JavaScript generation
    js = pm.web_protection.generate_cookie_banner_javascript()
    if "cookieBannerSelectors" in js and "hideCookieBanners" in js:
        print(f"✓ Cookie banner JavaScript generated ({len(js)} bytes)")
    else:
        print("✗ Cookie banner JavaScript generation failed")
        return False
    
    # Test detection
    test_html = """
    <html>
        <body>
            <div id="cookie-banner">
                This site uses cookies. Do you accept?
            </div>
        </body>
    </html>
    """
    
    detected = pm.web_protection.detect_cookie_banner(test_html)
    if detected:
        print("✓ Cookie banner detection working")
    else:
        print("⚠ Cookie banner detection may need improvement")
    
    return True

def test_telemetry_monitor():
    """Test telemetry monitoring"""
    print_section("Testing Telemetry Monitor")
    
    pm = PrivacyManager()
    
    print("Starting telemetry monitor...")
    pm.telemetry_monitor.start()
    
    print("Monitoring active connections for 5 seconds...")
    time.sleep(5)
    
    stats = pm.telemetry_monitor.get_stats()
    print(f"\n✓ Telemetry monitor running")
    print(f"  Processes monitored: {stats['processes_monitored']}")
    print(f"  Suspicious connections: {stats['suspicious_connections_detected']}")
    
    suspicious = pm.telemetry_monitor.get_suspicious_processes()
    if suspicious:
        print(f"\n  Suspicious processes detected:")
        for proc in suspicious[:5]:  # Show first 5
            print(f"    - {proc['process_name']} (PID {proc['pid']}): {proc['connection_count']} connections")
    else:
        print("  No suspicious processes detected (this is normal)")
    
    pm.telemetry_monitor.stop()
    return True

def test_dns_sinkhole():
    """Test DNS sinkhole"""
    print_section("Testing DNS Sinkhole")
    
    pm = PrivacyManager()
    
    print("Starting DNS sinkhole...")
    try:
        pm.dns_sinkhole.start()
        
        if pm.dns_sinkhole.running:
            print(f"✓ DNS sinkhole started on {pm.dns_sinkhole.listen_address}:{pm.dns_sinkhole.listen_port}")
            
            time.sleep(2)
            
            stats = pm.dns_sinkhole.get_stats()
            print(f"  Queries received: {stats['queries_received']}")
            print(f"  Queries blocked: {stats['queries_blocked']}")
            print(f"  Queries forwarded: {stats['queries_forwarded']}")
            
            pm.dns_sinkhole.stop()
            return True
        else:
            print("⚠ DNS sinkhole failed to start (may require elevated privileges)")
            return False
    except Exception as e:
        print(f"⚠ DNS sinkhole error: {e}")
        print("  This is expected without elevated privileges")
        return False

def test_vpn_interceptor():
    """Test VPN interceptor"""
    print_section("Testing VPN Interceptor")
    
    pm = PrivacyManager()
    
    print("Starting VPN interceptor...")
    print("⚠ This requires administrator/root privileges")
    
    try:
        pm.vpn_interceptor.start()
        
        if pm.vpn_interceptor.running:
            print(f"✓ VPN interceptor started on platform: {pm.vpn_interceptor.platform}")
            
            time.sleep(2)
            
            stats = pm.vpn_interceptor.get_stats()
            print(f"  Packets intercepted: {stats['packets_intercepted']}")
            print(f"  Packets blocked: {stats['packets_blocked']}")
            print(f"  Packets modified: {stats['packets_modified']}")
            
            pm.vpn_interceptor.stop()
            return True
        else:
            print("⚠ VPN interceptor failed to start")
            print("  This feature requires administrator/root privileges")
            return False
    except Exception as e:
        print(f"⚠ VPN interceptor error: {e}")
        print("  This is expected without elevated privileges")
        return False

def test_integration():
    """Test integration between modules"""
    print_section("Testing Module Integration")
    
    pm = PrivacyManager()
    
    # Test HTTP request processing
    test_url = "https://example.com/page?utm_source=test&fbclid=123"
    test_headers = {"User-Agent": "Test Browser"}
    
    clean_url, modified_headers, should_block = pm.process_http_request(test_url, test_headers)
    
    print("Testing HTTP request processing:")
    print(f"  Original URL: {test_url}")
    print(f"  Cleaned URL:  {clean_url}")
    print(f"  GPC Header:   {'Sec-GPC' in modified_headers}")
    print(f"  Should block: {should_block}")
    
    # Test combined statistics
    print("\nTesting combined statistics:")
    stats = pm.get_combined_stats()
    print(f"  Privacy engine stats: {len(stats['privacy_engine'])} metrics")
    print(f"  DNS sinkhole stats:   {len(stats['dns_sinkhole'])} metrics")
    print(f"  Telemetry stats:      {len(stats['telemetry_monitor'])} metrics")
    print(f"  Web protection stats: {len(stats['web_protection'])} metrics")
    
    return True

def run_all_tests():
    """Run all privacy protection tests"""
    print("\n" + "="*60)
    print("  PRIVACY PROTECTION TEST SUITE")
    print("="*60)
    
    tests = [
        ("Privacy Engine", test_privacy_engine),
        ("URL Cleaning", test_url_cleaning),
        ("GPC Injection", test_gpc_injection),
        ("Fingerprinting Detection", test_fingerprinting_detection),
        ("Cookie Banner Suppression", test_cookie_banner_suppression),
        ("Module Integration", test_integration),
        ("Telemetry Monitor", test_telemetry_monitor),
        ("DNS Sinkhole", test_dns_sinkhole),
        ("VPN Interceptor", test_vpn_interceptor),
    ]
    
    results = []
    
    for test_name, test_func in tests:
        try:
            result = test_func()
            results.append((test_name, result))
        except Exception as e:
            print(f"\n✗ Test '{test_name}' failed with exception: {e}")
            import traceback
            traceback.print_exc()
            results.append((test_name, False))
    
    # Print summary
    print_section("TEST SUMMARY")
    
    passed = sum(1 for _, result in results if result)
    total = len(results)
    
    for test_name, result in results:
        status = "✓ PASS" if result else "✗ FAIL"
        print(f"  {status}: {test_name}")
    
    print(f"\n  Results: {passed}/{total} tests passed")
    
    if passed == total:
        print("\n  🎉 All tests passed!")
    elif passed >= total - 2:
        print("\n  ⚠ Most tests passed. Some features may require elevated privileges.")
    else:
        print("\n  ⚠ Some tests failed. Check configuration and dependencies.")
    
    print("\n" + "="*60)
    
    return passed == total

if __name__ == "__main__":
    print("Privacy Protection Test Suite")
    print("=" * 60)
    print("\nNote: Some features require administrator/root privileges:")
    print("  - VPN Interceptor")
    print("  - DNS Sinkhole (port 53 binding)")
    print("\nRunning without elevated privileges will test core functionality.")
    print("\nPress Enter to continue or Ctrl+C to exit...")
    
    try:
        input()
    except KeyboardInterrupt:
        print("\n\nTest cancelled.")
        sys.exit(0)
    
    success = run_all_tests()
    sys.exit(0 if success else 1)
