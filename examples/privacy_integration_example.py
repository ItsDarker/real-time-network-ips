"""
Privacy Protection Integration Example
Demonstrates how to integrate privacy protection into your own projects
"""

import sys
import time
sys.path.insert(0, '..')

from security.privacy_manager import PrivacyManager

def example_basic_usage():
    """Example: Basic privacy protection usage"""
    print("\n" + "="*60)
    print("Example 1: Basic Usage")
    print("="*60 + "\n")
    
    # Create privacy manager
    pm = PrivacyManager()
    
    # Start all privacy protection
    pm.start_all()
    print("Privacy protection started\n")
    
    # Check if domain should be blocked
    test_domains = [
        "google-analytics.com",
        "facebook.com",
        "github.com",  # Should not be blocked
    ]
    
    print("Testing domain blocking:")
    for domain in test_domains:
        should_block, reason = pm.should_block_domain(domain)
        if should_block:
            print(f"  🚫 {domain} - {reason}")
        else:
            print(f"  ✅ {domain} - Allowed")
    
    # Stop protection
    print("\nStopping privacy protection...")
    pm.stop_all()

def example_http_processing():
    """Example: Process HTTP requests"""
    print("\n" + "="*60)
    print("Example 2: HTTP Request Processing")
    print("="*60 + "\n")
    
    pm = PrivacyManager()
    pm.start_all()
    
    # Example HTTP request
    url = "https://example.com/page?utm_source=google&fbclid=abc123"
    headers = {
        "User-Agent": "Mozilla/5.0",
        "Accept": "text/html"
    }
    
    print(f"Original URL: {url}")
    print(f"Original headers: {headers}\n")
    
    # Process request
    clean_url, modified_headers, should_block = pm.process_http_request(url, headers)
    
    print(f"Cleaned URL: {clean_url}")
    print(f"Modified headers: {modified_headers}")
    print(f"Should block: {should_block}")
    
    pm.stop_all()

def example_statistics():
    """Example: Get privacy statistics"""
    print("\n" + "="*60)
    print("Example 3: Privacy Statistics")
    print("="*60 + "\n")
    
    pm = PrivacyManager()
    pm.start_all()
    
    # Simulate some activity
    print("Simulating activity...\n")
    test_domains = [
        "google-analytics.com",
        "doubleclick.net",
        "scorecardresearch.com",
        "connect.facebook.net",
    ]
    
    for domain in test_domains:
        pm.should_block_domain(domain)
        time.sleep(0.1)
    
    # Get statistics
    stats = pm.get_combined_stats()
    
    print("Privacy Engine Statistics:")
    for key, value in stats['privacy_engine'].items():
        print(f"  {key}: {value}")
    
    print("\nDNS Sinkhole Statistics:")
    for key, value in stats['dns_sinkhole'].items():
        print(f"  {key}: {value}")
    
    print("\nTelemetry Monitor Statistics:")
    for key, value in stats['telemetry_monitor'].items():
        if isinstance(value, list):
            print(f"  {key}: {len(value)} items")
        else:
            print(f"  {key}: {value}")
    
    pm.stop_all()

def example_custom_blocking():
    """Example: Add custom domains to blocklist"""
    print("\n" + "="*60)
    print("Example 4: Custom Domain Blocking")
    print("="*60 + "\n")
    
    pm = PrivacyManager()
    pm.start_all()
    
    # Add custom tracker domain
    custom_domain = "my-custom-tracker.com"
    pm.privacy_engine.blocked_domains.add(custom_domain)
    
    print(f"Added custom domain: {custom_domain}")
    
    # Test blocking
    should_block, reason = pm.should_block_domain(custom_domain)
    print(f"Should block {custom_domain}: {should_block}")
    
    # Add to DNS sinkhole
    pm.dns_sinkhole.add_blocked_domain(custom_domain)
    print(f"Added to DNS sinkhole: {custom_domain}")
    
    pm.stop_all()

def example_web_protection():
    """Example: Web protection features"""
    print("\n" + "="*60)
    print("Example 5: Web Protection Features")
    print("="*60 + "\n")
    
    pm = PrivacyManager()
    
    # Test script blocking
    print("Testing script blocking:")
    test_scripts = [
        "https://www.google-analytics.com/analytics.js",
        "https://connect.facebook.net/en_US/fbevents.js",
        "https://cdn.example.com/normal-script.js",
    ]
    
    for script in test_scripts:
        should_block, reason = pm.web_protection.should_block_script(script)
        if should_block:
            print(f"  🚫 {script}")
            print(f"     Reason: {reason}")
        else:
            print(f"  ✅ {script}")
    
    # Test GPC injection
    print("\nTesting GPC injection:")
    headers = {"User-Agent": "Test"}
    modified = pm.web_protection.inject_gpc_header(headers)
    print(f"  Original: {headers}")
    print(f"  Modified: {modified}")
    
    # Test cookie banner detection
    print("\nTesting cookie banner detection:")
    html = """
    <html>
        <body>
            <div id="cookie-banner" class="cookie-consent">
                This site uses cookies. Accept?
            </div>
        </body>
    </html>
    """
    
    detected = pm.web_protection.detect_cookie_banner(html)
    print(f"  Cookie banner detected: {detected}")
    
    if detected:
        css = pm.web_protection.generate_cookie_banner_css()
        print(f"  Generated CSS rules: {len(css)} bytes")

def example_telemetry_monitoring():
    """Example: Monitor telemetry connections"""
    print("\n" + "="*60)
    print("Example 6: Telemetry Monitoring")
    print("="*60 + "\n")
    
    pm = PrivacyManager()
    pm.start_all()
    
    print("Monitoring telemetry for 10 seconds...")
    print("(Open some apps to see connections)\n")
    
    time.sleep(10)
    
    # Get suspicious processes
    suspicious = pm.telemetry_monitor.get_suspicious_processes()
    
    if suspicious:
        print(f"Found {len(suspicious)} suspicious processes:")
        for proc in suspicious:
            print(f"  - {proc['process_name']} (PID {proc['pid']})")
            print(f"    Connections: {proc['connection_count']}")
    else:
        print("No suspicious processes detected")
    
    pm.stop_all()

def example_packet_integration():
    """Example: Integrate with packet analysis"""
    print("\n" + "="*60)
    print("Example 7: Packet Analysis Integration")
    print("="*60 + "\n")
    
    from security.threat_detector import ThreatDetector
    from security.privacy_engine import PrivacyEngine
    
    # Create privacy-aware threat detector
    privacy_engine = PrivacyEngine()
    threat_detector = ThreatDetector(privacy_engine=privacy_engine)
    
    # Simulate packet with tracker domain
    packet_data = {
        'protocol': 'DNS',
        'src': '192.168.1.100',
        'dst': '8.8.8.8',
        'info': 'Query google-analytics.com',
        'direction': 'outgoing'
    }
    
    print("Analyzing packet:")
    print(f"  Protocol: {packet_data['protocol']}")
    print(f"  Info: {packet_data['info']}")
    
    # Analyze with privacy protection
    threat_info = threat_detector.analyze_packet(packet_data)
    
    if threat_info['is_malicious']:
        print(f"\n  ⚠️ Threat detected!")
        print(f"  Type: {threat_info['threat_type']}")
        print(f"  Level: {threat_info['threat_level']}")
        print(f"  Description: {threat_info['threat_description']}")
        
        if threat_info.get('recommendations'):
            print(f"  Recommendations:")
            for rec in threat_info['recommendations']:
                print(f"    - {rec}")
    else:
        print(f"\n  ✅ No threats detected")

def example_advanced_configuration():
    """Example: Advanced configuration"""
    print("\n" + "="*60)
    print("Example 8: Advanced Configuration")
    print("="*60 + "\n")
    
    pm = PrivacyManager()
    
    # Configure privacy engine
    print("Configuring privacy engine...")
    pm.privacy_engine.enabled = True
    pm.privacy_engine.update_interval = timedelta(hours=48)  # Update every 48 hours
    
    # Configure DNS sinkhole
    print("Configuring DNS sinkhole...")
    pm.dns_sinkhole.listen_port = 5353  # Use alternate port
    pm.dns_sinkhole.upstream_dns = "1.1.1.1"  # Use Cloudflare DNS
    
    # Configure telemetry monitor
    print("Configuring telemetry monitor...")
    pm.telemetry_monitor.max_connections_per_minute = 100  # Higher threshold
    
    # Configure web protection
    print("Configuring web protection...")
    pm.web_protection.gpc_enabled = True
    pm.web_protection.enabled = True
    
    print("\nConfiguration complete")
    print(f"  Privacy engine enabled: {pm.privacy_engine.enabled}")
    print(f"  DNS listen port: {pm.dns_sinkhole.listen_port}")
    print(f"  DNS upstream: {pm.dns_sinkhole.upstream_dns}")
    print(f"  Telemetry threshold: {pm.telemetry_monitor.max_connections_per_minute}/min")
    print(f"  GPC enabled: {pm.web_protection.gpc_enabled}")

def main():
    """Run all examples"""
    print("\n" + "="*70)
    print("  PRIVACY PROTECTION INTEGRATION EXAMPLES")
    print("="*70)
    
    examples = [
        ("Basic Usage", example_basic_usage),
        ("HTTP Processing", example_http_processing),
        ("Statistics", example_statistics),
        ("Custom Blocking", example_custom_blocking),
        ("Web Protection", example_web_protection),
        ("Telemetry Monitoring", example_telemetry_monitoring),
        ("Packet Integration", example_packet_integration),
        ("Advanced Configuration", example_advanced_configuration),
    ]
    
    print("\nAvailable examples:")
    for i, (name, _) in enumerate(examples, 1):
        print(f"  {i}. {name}")
    
    print("\nChoose an example (1-{}) or 'all' to run all: ".format(len(examples)), end='')
    
    try:
        choice = input().strip().lower()
        
        if choice == 'all':
            for name, func in examples:
                try:
                    func()
                    time.sleep(1)
                except Exception as e:
                    print(f"\n⚠️ Error in {name}: {e}")
                    import traceback
                    traceback.print_exc()
        else:
            try:
                idx = int(choice) - 1
                if 0 <= idx < len(examples):
                    name, func = examples[idx]
                    func()
                else:
                    print("Invalid choice")
            except ValueError:
                print("Invalid input")
        
        print("\n" + "="*70)
        print("  Examples complete!")
        print("="*70)
        
    except KeyboardInterrupt:
        print("\n\nExamples cancelled.")

if __name__ == "__main__":
    # Import required modules
    from datetime import timedelta
    main()
