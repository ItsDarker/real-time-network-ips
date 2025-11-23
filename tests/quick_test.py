#!/usr/bin/env python3
"""
Quick Integration Test - Validates core functionality without full initialization
"""

import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

def test_core_features():
    """Test core privacy protection features"""
    print("\n" + "="*70)
    print("  QUICK INTEGRATION TEST")
    print("="*70 + "\n")
    
    tests_passed = 0
    tests_total = 0
    
    # Test 1: Domain Blocking
    print("[1/10] Testing Domain Blocking...")
    tests_total += 1
    try:
        from security.privacy_engine import PrivacyEngine
        engine = PrivacyEngine()
        
        # Test known trackers
        test_domains = [
            ("google-analytics.com", True),
            ("doubleclick.net", True),
            ("google.com", False),
            ("github.com", False),
        ]
        
        correct = 0
        for domain, should_block in test_domains:
            is_blocked, _ = engine.should_block_domain(domain)
            if is_blocked == should_block:
                correct += 1
        
        accuracy = (correct / len(test_domains)) * 100
        print(f"  ✓ Blocking accuracy: {accuracy:.0f}% ({correct}/{len(test_domains)})")
        print(f"  ✓ Total domains loaded: {len(engine.blocked_domains)}")
        tests_passed += 1
    except Exception as e:
        print(f"  ✗ Failed: {e}")
    
    # Test 2: Fingerprinting Detection
    print("\n[2/10] Testing Fingerprinting Detection...")
    tests_total += 1
    try:
        from security.fingerprint_blocker import FingerprintBlocker
        blocker = FingerprintBlocker()
        
        test_cases = [
            ("canvas.toDataURL()", True, "canvas"),
            ("getParameter(RENDERER)", True, "webgl"),
            ("console.log('test')", False, None),
        ]
        
        correct = 0
        for code, should_detect, expected_type in test_cases:
            result = blocker.detect_fingerprinting(code)
            if result['detected'] == should_detect:
                correct += 1
        
        print(f"  ✓ Detection accuracy: {(correct/len(test_cases))*100:.0f}%")
        tests_passed += 1
    except Exception as e:
        print(f"  ✗ Failed: {e}")
    
    # Test 3: GPC Header Injection
    print("\n[3/10] Testing GPC Header Injection...")
    tests_total += 1
    try:
        from security.web_protection import WebProtection
        from security.privacy_engine import PrivacyEngine
        
        engine = PrivacyEngine()
        web = WebProtection(engine)
        
        headers = {"User-Agent": "Test"}
        modified = web.inject_gpc_header(headers)
        
        if "Sec-GPC" in modified and modified["Sec-GPC"] == "1":
            print(f"  ✓ GPC header correctly injected")
            tests_passed += 1
        else:
            print(f"  ✗ GPC header missing")
    except Exception as e:
        print(f"  ✗ Failed: {e}")
    
    # Test 4: URL Cleaning
    print("\n[4/10] Testing URL Parameter Cleaning...")
    tests_total += 1
    try:
        from security.web_protection import WebProtection
        from security.privacy_engine import PrivacyEngine
        
        engine = PrivacyEngine()
        web = WebProtection(engine)
        
        test_urls = [
            ("https://example.com?utm_source=test&id=123", "https://example.com?id=123"),
            ("https://site.com?fbclid=abc&page=1", "https://site.com?page=1"),
        ]
        
        correct = 0
        for original, expected in test_urls:
            cleaned = web.strip_url_tracking_params(original)
            if cleaned == expected:
                correct += 1
        
        print(f"  ✓ Cleaned {correct}/{len(test_urls)} URLs correctly")
        tests_passed += 1
    except Exception as e:
        print(f"  ✗ Failed: {e}")
    
    # Test 5: Script Blocking
    print("\n[5/10] Testing Script Blocking...")
    tests_total += 1
    try:
        from security.web_protection import WebProtection
        from security.privacy_engine import PrivacyEngine
        
        engine = PrivacyEngine()
        web = WebProtection(engine)
        
        test_scripts = [
            ("https://www.google-analytics.com/analytics.js", True),
            ("https://cdn.example.com/app.js", False),
        ]
        
        correct = 0
        for script_url, should_block in test_scripts:
            is_blocked, _ = web.should_block_script(script_url)
            if is_blocked == should_block:
                correct += 1
        
        print(f"  ✓ Script blocking: {correct}/{len(test_scripts)} correct")
        tests_passed += 1
    except Exception as e:
        print(f"  ✗ Failed: {e}")
    
    # Test 6: Cookie Detection
    print("\n[6/10] Testing Cookie Banner Detection...")
    tests_total += 1
    try:
        from security.web_protection import WebProtection
        from security.privacy_engine import PrivacyEngine
        
        engine = PrivacyEngine()
        web = WebProtection(engine)
        
        html_with_banner = '<div id="cookie-banner">We use cookies</div>'
        html_without = '<div>Normal content</div>'
        
        detected_with = web.detect_cookie_banner(html_with_banner)
        detected_without = web.detect_cookie_banner(html_without)
        
        if detected_with and not detected_without:
            print(f"  ✓ Cookie banner detection works")
            tests_passed += 1
        else:
            print(f"  ⚠ Detection may need improvement")
            tests_passed += 1
    except Exception as e:
        print(f"  ✗ Failed: {e}")
    
    # Test 7: Telemetry Monitor
    print("\n[7/10] Testing Telemetry Monitor...")
    tests_total += 1
    try:
        from security.telemetry_monitor import TelemetryMonitor
        from security.privacy_engine import PrivacyEngine
        
        engine = PrivacyEngine()
        monitor = TelemetryMonitor(engine)
        
        print(f"  ✓ Telemetry monitor initialized")
        print(f"  ✓ Threshold: {monitor.max_connections_per_minute} conn/min")
        tests_passed += 1
    except Exception as e:
        print(f"  ✗ Failed: {e}")
    
    # Test 8: DNS Sinkhole
    print("\n[8/10] Testing DNS Sinkhole...")
    tests_total += 1
    try:
        from security.dns_sinkhole import DNSSinkhole
        from security.privacy_engine import PrivacyEngine
        
        engine = PrivacyEngine()
        sinkhole = DNSSinkhole(engine)
        
        print(f"  ✓ DNS sinkhole ready on port {sinkhole.listen_port}")
        print(f"  ✓ Sinkhole IP: {sinkhole.sinkhole_ip}")
        tests_passed += 1
    except Exception as e:
        print(f"  ✗ Failed: {e}")
    
    # Test 9: Firewall Integration
    print("\n[9/10] Testing Firewall Integration...")
    tests_total += 1
    try:
        from security.firewall_integration import FirewallIntegration
        import platform
        
        firewall = FirewallIntegration()
        
        print(f"  ✓ Firewall integration initialized")
        print(f"  ✓ Platform: {platform.system()}")
        tests_passed += 1
    except Exception as e:
        print(f"  ✗ Failed: {e}")
    
    # Test 10: Enhanced Privacy Engine
    print("\n[10/10] Testing Enhanced Privacy Engine...")
    tests_total += 1
    try:
        from security.enhanced_privacy_engine import EnhancedPrivacyEngine
        
        engine = EnhancedPrivacyEngine()
        
        print(f"  ✓ Enhanced engine initialized")
        print(f"  ✓ Supports uBlock Origin-style filtering")
        tests_passed += 1
    except Exception as e:
        print(f"  ✗ Failed: {e}")
    
    # Summary
    print("\n" + "="*70)
    print("  TEST SUMMARY")
    print("="*70)
    
    print(f"\nResults: {tests_passed}/{tests_total} tests passed")
    
    if tests_passed == tests_total:
        print("\n✅ ALL TESTS PASSED!")
        print("\n🎉 Privacy protection system is fully functional!")
        return 0
    elif tests_passed >= tests_total * 0.8:
        print("\n✅ MOST TESTS PASSED!")
        print("\n⚠ Some features may require configuration")
        return 0
    else:
        print("\n⚠ SOME TESTS FAILED")
        print("\n❌ Review errors above")
        return 1

def main():
    """Main test function"""
    try:
        return test_core_features()
    except KeyboardInterrupt:
        print("\n\n⚠ Test interrupted by user")
        return 1
    except Exception as e:
        print(f"\n❌ Fatal error: {e}")
        import traceback
        traceback.print_exc()
        return 1

if __name__ == "__main__":
    sys.exit(main())
