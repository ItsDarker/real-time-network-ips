"""
Web Protection - Browser tracking protection including GPC, cookie banner suppression,
and tracking script blocking
"""

import re
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
import json

class WebProtection:
    """Web tracking protection and privacy controls"""
    
    def __init__(self, privacy_engine):
        self.privacy_engine = privacy_engine
        self.enabled = True
        
        # Global Privacy Control
        self.gpc_enabled = True
        
        # Tracking script patterns
        self.tracking_scripts = [
            r'google-analytics\.com/analytics\.js',
            r'google-analytics\.com/ga\.js',
            r'googletagmanager\.com/gtm\.js',
            r'connect\.facebook\.net',
            r'analytics\.twitter\.com',
            r'doubleclick\.net',
            r'scorecardresearch\.com',
            r'chartbeat\.com',
            r'newrelic\.com/.*\.js',
            r'hotjar\.com',
            r'mouseflow\.com',
            r'crazyegg\.com',
            r'optimizely\.com',
            r'segment\.(com|io)',
            r'mixpanel\.com',
            r'amplitude\.com',
        ]
        
        # Fingerprinting script patterns
        self.fingerprint_scripts = [
            r'fingerprintjs',
            r'clientjs',
            r'evercookie',
            r'canvas.*fingerprint',
            r'font.*detect',
        ]
        
        # Tracking pixels patterns
        self.tracking_pixels = [
            r'\.facebook\.com/tr\?',
            r'\.doubleclick\.net/.*pixel',
            r'analytics\.google\.com/.*collect',
            r'\.twitter\.com/i/adsct',
            r'\.bing\.com/.*pixel',
        ]
        
        # Cookie banner selectors (CSS)
        self.cookie_banner_selectors = [
            '#cookie-banner',
            '#cookie-notice',
            '#cookie-consent',
            '.cookie-banner',
            '.cookie-notice',
            '.cookie-consent',
            '.cookie-overlay',
            '[class*="cookie"][class*="banner"]',
            '[class*="cookie"][class*="consent"]',
            '[id*="cookie"][id*="banner"]',
            '[id*="cookie"][id*="consent"]',
            '[class*="gdpr"]',
            '[id*="gdpr"]',
        ]
        
        # Cookie banner keywords (for detection)
        self.cookie_keywords = [
            'cookie', 'cookies', 'consent', 'privacy policy',
            'we use cookies', 'this site uses cookies',
            'gdpr', 'accept cookies', 'cookie settings'
        ]
        
        # Statistics
        self.stats = {
            'scripts_blocked': 0,
            'pixels_blocked': 0,
            'fingerprint_blocked': 0,
            'gpc_injected': 0,
            'cookie_banners_suppressed': 0
        }
        
    def inject_gpc_header(self, headers):
        """
        Inject Global Privacy Control header
        
        Args:
            headers (dict): HTTP headers
            
        Returns:
            dict: Modified headers with GPC
        """
        if not self.gpc_enabled:
            return headers
        
        headers = headers.copy()
        headers['Sec-GPC'] = '1'
        self.stats['gpc_injected'] += 1
        self.privacy_engine.stats['gpc_signals_sent'] += 1
        
        return headers
    
    def inject_gpc_javascript(self):
        """
        Generate JavaScript to inject GPC signal into browser
        
        Returns:
            str: JavaScript code
        """
        return """
        (function() {
            if (typeof navigator.globalPrivacyControl === 'undefined') {
                Object.defineProperty(navigator, 'globalPrivacyControl', {
                    value: true,
                    writable: false,
                    configurable: false
                });
            }
        })();
        """
    
    def should_block_script(self, script_url):
        """
        Check if script should be blocked
        
        Args:
            script_url (str): Script URL
            
        Returns:
            tuple: (should_block, reason)
        """
        if not self.enabled:
            return False, None
        
        script_url_lower = script_url.lower()
        
        # Check tracking scripts
        for pattern in self.tracking_scripts:
            if re.search(pattern, script_url_lower):
                self.stats['scripts_blocked'] += 1
                return True, f"Tracking script: {pattern}"
        
        # Check fingerprinting scripts
        for pattern in self.fingerprint_scripts:
            if re.search(pattern, script_url_lower):
                self.stats['fingerprint_blocked'] += 1
                return True, f"Fingerprinting script: {pattern}"
        
        # Check against domain blocklist
        parsed = urlparse(script_url)
        domain = parsed.netloc
        should_block, reason = self.privacy_engine.should_block_domain(domain)
        if should_block:
            self.stats['scripts_blocked'] += 1
            return True, reason
        
        return False, None
    
    def should_block_pixel(self, pixel_url):
        """
        Check if tracking pixel should be blocked
        
        Args:
            pixel_url (str): Pixel URL
            
        Returns:
            tuple: (should_block, reason)
        """
        if not self.enabled:
            return False, None
        
        pixel_url_lower = pixel_url.lower()
        
        # Check tracking pixel patterns
        for pattern in self.tracking_pixels:
            if re.search(pattern, pixel_url_lower):
                self.stats['pixels_blocked'] += 1
                return True, f"Tracking pixel: {pattern}"
        
        # Check for 1x1 pixel images (common for tracking)
        if '1x1' in pixel_url_lower or 'pixel' in pixel_url_lower:
            parsed = urlparse(pixel_url)
            domain = parsed.netloc
            should_block, reason = self.privacy_engine.should_block_domain(domain)
            if should_block:
                self.stats['pixels_blocked'] += 1
                return True, "Tracking pixel from blocked domain"
        
        return False, None
    
    def strip_url_tracking_params(self, url):
        """
        Remove tracking parameters from URL
        
        Args:
            url (str): URL to clean
            
        Returns:
            str: Cleaned URL
        """
        return self.privacy_engine.strip_tracking_parameters(url)
    
    def generate_cookie_banner_css(self):
        """
        Generate CSS to hide cookie banners
        
        Returns:
            str: CSS code
        """
        css_rules = []
        
        for selector in self.cookie_banner_selectors:
            css_rules.append(f"{selector} {{ display: none !important; visibility: hidden !important; }}")
        
        return '\n'.join(css_rules)
    
    def generate_cookie_banner_javascript(self):
        """
        Generate JavaScript to auto-reject cookie banners
        
        Returns:
            str: JavaScript code
        """
        return """
        (function() {
            // Cookie banner suppression
            const cookieBannerSelectors = """ + json.dumps(self.cookie_banner_selectors) + """;
            
            // Hide cookie banners
            function hideCookieBanners() {
                cookieBannerSelectors.forEach(selector => {
                    const elements = document.querySelectorAll(selector);
                    elements.forEach(el => {
                        el.style.display = 'none';
                        el.style.visibility = 'hidden';
                        el.remove();
                    });
                });
            }
            
            // Auto-click reject buttons
            function autoRejectCookies() {
                const rejectKeywords = ['reject', 'decline', 'deny', 'refuse', 'necessary only'];
                const buttons = document.querySelectorAll('button, a[role="button"]');
                
                buttons.forEach(button => {
                    const text = button.textContent.toLowerCase();
                    if (rejectKeywords.some(keyword => text.includes(keyword))) {
                        button.click();
                    }
                });
            }
            
            // Set common cookie consent flags
            function setConsentFlags() {
                const consentKeys = [
                    'cookieConsent', 'gdprConsent', 'cookieAccepted',
                    'privacyAccepted', 'cookiesAccepted'
                ];
                
                consentKeys.forEach(key => {
                    try {
                        localStorage.setItem(key, 'false');
                        sessionStorage.setItem(key, 'false');
                    } catch (e) {}
                });
                
                // Set cookie consent cookies
                document.cookie = 'cookieConsent=false; path=/; max-age=31536000';
                document.cookie = 'gdprConsent=false; path=/; max-age=31536000';
            }
            
            // Run on load
            if (document.readyState === 'loading') {
                document.addEventListener('DOMContentLoaded', () => {
                    hideCookieBanners();
                    autoRejectCookies();
                    setConsentFlags();
                });
            } else {
                hideCookieBanners();
                autoRejectCookies();
                setConsentFlags();
            }
            
            // Monitor for dynamically added banners
            const observer = new MutationObserver(() => {
                hideCookieBanners();
            });
            
            observer.observe(document.body, {
                childList: true,
                subtree: true
            });
            
            // Intercept common cookie banner scripts
            const originalAppendChild = Element.prototype.appendChild;
            Element.prototype.appendChild = function(child) {
                if (child.tagName === 'SCRIPT') {
                    const src = child.src || '';
                    const cookieScripts = ['cookie-consent', 'cookiebot', 'onetrust', 'trustarc'];
                    if (cookieScripts.some(script => src.toLowerCase().includes(script))) {
                        console.log('Blocked cookie consent script:', src);
                        return child;
                    }
                }
                return originalAppendChild.call(this, child);
            };
        })();
        """
    
    def detect_cookie_banner(self, html_content):
        """
        Detect if page contains a cookie banner
        
        Args:
            html_content (str): HTML content
            
        Returns:
            bool: True if cookie banner detected
        """
        html_lower = html_content.lower()
        
        for keyword in self.cookie_keywords:
            if keyword in html_lower:
                # Check if it's in a likely banner context
                if any(selector.strip('.#[]') in html_lower for selector in self.cookie_banner_selectors[:5]):
                    return True
        
        return False
    
    def process_http_response(self, response_headers, response_body):
        """
        Process HTTP response to inject protection scripts
        
        Args:
            response_headers (dict): Response headers
            response_body (bytes): Response body
            
        Returns:
            tuple: (modified_headers, modified_body)
        """
        try:
            # Check if HTML content
            content_type = response_headers.get('Content-Type', '').lower()
            if 'text/html' not in content_type:
                return response_headers, response_body
            
            # Decode body
            html_content = response_body.decode('utf-8', errors='ignore')
            
            # Inject protection scripts
            protection_script = f"""
            <script type="text/javascript">
            // Global Privacy Control
            {self.inject_gpc_javascript()}
            
            // Cookie Banner Suppression
            {self.generate_cookie_banner_javascript()}
            </script>
            
            <style type="text/css">
            /* Cookie Banner Hiding */
            {self.generate_cookie_banner_css()}
            </style>
            """
            
            # Inject before closing head tag or at start of body
            if '</head>' in html_content:
                html_content = html_content.replace('</head>', protection_script + '</head>', 1)
            elif '<body>' in html_content:
                html_content = html_content.replace('<body>', '<body>' + protection_script, 1)
            else:
                html_content = protection_script + html_content
            
            # Track if cookie banner was suppressed
            if self.detect_cookie_banner(html_content):
                self.stats['cookie_banners_suppressed'] += 1
                self.privacy_engine.stats['cookie_banners_suppressed'] += 1
            
            # Update Content-Length header
            modified_body = html_content.encode('utf-8')
            response_headers['Content-Length'] = str(len(modified_body))
            
            return response_headers, modified_body
            
        except Exception as e:
            print(f"Error processing HTTP response: {e}")
            return response_headers, response_body
    
    def get_stats(self):
        """Get web protection statistics"""
        return self.stats.copy()
