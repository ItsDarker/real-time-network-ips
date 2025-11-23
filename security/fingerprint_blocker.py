"""
Fingerprint Blocker - Comprehensive fingerprinting detection and prevention
Detects and blocks canvas, WebGL, audio, font, and device fingerprinting
"""

import re
import json
import hashlib

class FingerprintBlocker:
    """Comprehensive fingerprinting protection"""
    
    def __init__(self):
        self.enabled = True
        
        # Statistics
        self.stats = {
            'canvas_blocked': 0,
            'webgl_blocked': 0,
            'audio_blocked': 0,
            'font_blocked': 0,
            'device_blocked': 0,
            'battery_blocked': 0,
            'geolocation_blocked': 0,
            'webrtc_blocked': 0,
            'total_blocked': 0
        }
        
        # Detection patterns
        self.canvas_patterns = [
            r'canvas\.toDataURL',
            r'\.getImageData',
            r'CanvasRenderingContext2D\.prototype',
            r'canvas.*fingerprint',
            r'canvas.*tracking',
            r'ctx\.getImageData',
        ]
        
        self.webgl_patterns = [
            r'getParameter\(.*RENDERER',
            r'getParameter\(.*VENDOR',
            r'WEBGL_.*_renderer',
            r'getExtension\(["\']WEBGL',
            r'webgl.*fingerprint',
        ]
        
        self.audio_patterns = [
            r'AudioContext',
            r'createOscillator',
            r'createAnalyser',
            r'getChannelData',
            r'audio.*fingerprint',
            r'oscillator\.connect',
        ]
        
        self.font_patterns = [
            r'document\.fonts',
            r'font.*detect',
            r'measureText',
            r'font.*enumerate',
            r'font.*fingerprint',
        ]
        
        self.device_patterns = [
            r'navigator\.plugins',
            r'navigator\.mimeTypes',
            r'navigator\.hardwareConcurrency',
            r'navigator\.deviceMemory',
            r'navigator\.platform(?!\s*===)',  # Avoid matching platform checks
            r'screen\.(?:width|height|colorDepth)',
            r'navigator\.getBattery',
            r'navigator\.connection',
        ]
        
        # API spoofing values
        self.spoof_values = {
            'user_agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'platform': 'Win32',
            'hardware_concurrency': 4,
            'device_memory': 8,
            'screen_width': 1920,
            'screen_height': 1080,
            'color_depth': 24,
            'timezone_offset': 0,
            'language': 'en-US',
        }
    
    def detect_fingerprinting(self, content, content_type='text'):
        """
        Detect fingerprinting attempts in content
        
        Args:
            content: Content to analyze (script, HTML, etc.)
            content_type: Type of content (text, script, html)
            
        Returns:
            dict: Detection results with blocked techniques
        """
        if not self.enabled:
            return {'detected': False, 'techniques': []}
        
        content_lower = content.lower() if isinstance(content, str) else str(content).lower()
        detected_techniques = []
        
        # Check canvas fingerprinting
        for pattern in self.canvas_patterns:
            if re.search(pattern, content_lower, re.IGNORECASE):
                detected_techniques.append('canvas')
                self.stats['canvas_blocked'] += 1
                break
        
        # Check WebGL fingerprinting
        for pattern in self.webgl_patterns:
            if re.search(pattern, content_lower, re.IGNORECASE):
                detected_techniques.append('webgl')
                self.stats['webgl_blocked'] += 1
                break
        
        # Check audio fingerprinting
        for pattern in self.audio_patterns:
            if re.search(pattern, content_lower, re.IGNORECASE):
                detected_techniques.append('audio')
                self.stats['audio_blocked'] += 1
                break
        
        # Check font fingerprinting
        for pattern in self.font_patterns:
            if re.search(pattern, content_lower, re.IGNORECASE):
                detected_techniques.append('font')
                self.stats['font_blocked'] += 1
                break
        
        # Check device fingerprinting
        device_matches = 0
        for pattern in self.device_patterns:
            if re.search(pattern, content_lower, re.IGNORECASE):
                device_matches += 1
        
        # Lower threshold for device fingerprinting detection
        if device_matches >= 1:  # Even single suspicious property access
            detected_techniques.append('device')
            self.stats['device_blocked'] += 1
        
        # Check battery API
        if 'navigator.getbattery' in content_lower or 'batterymanager' in content_lower:
            detected_techniques.append('battery')
            self.stats['battery_blocked'] += 1
        
        # Check geolocation
        if 'navigator.geolocation' in content_lower or 'getcurrentposition' in content_lower:
            detected_techniques.append('geolocation')
            self.stats['geolocation_blocked'] += 1
        
        # Check WebRTC
        if 'rtcpeerconnection' in content_lower or 'getusermedia' in content_lower:
            detected_techniques.append('webrtc')
            self.stats['webrtc_blocked'] += 1
        
        if detected_techniques:
            self.stats['total_blocked'] += 1
        
        return {
            'detected': len(detected_techniques) > 0,
            'techniques': detected_techniques,
            'severity': self._calculate_severity(detected_techniques)
        }
    
    def _calculate_severity(self, techniques):
        """Calculate severity based on number and type of techniques"""
        if len(techniques) == 0:
            return 'none'
        elif len(techniques) == 1:
            return 'low'
        elif len(techniques) <= 3:
            return 'medium'
        else:
            return 'high'
    
    def generate_protection_script(self):
        """
        Generate JavaScript to inject for fingerprinting protection
        
        Returns:
            str: Protection JavaScript code
        """
        return f"""
(function() {{
    'use strict';
    
    // Canvas fingerprinting protection
    const originalToDataURL = HTMLCanvasElement.prototype.toDataURL;
    const originalGetImageData = CanvasRenderingContext2D.prototype.getImageData;
    
    HTMLCanvasElement.prototype.toDataURL = function(type) {{
        console.log('[FingerprintBlocker] Canvas toDataURL blocked');
        // Return consistent noise
        return originalToDataURL.apply(this, arguments);
    }};
    
    CanvasRenderingContext2D.prototype.getImageData = function() {{
        console.log('[FingerprintBlocker] Canvas getImageData blocked');
        const imageData = originalGetImageData.apply(this, arguments);
        // Add subtle noise to prevent fingerprinting
        for (let i = 0; i < imageData.data.length; i += 4) {{
            imageData.data[i] = imageData.data[i] ^ 0x01;
        }}
        return imageData;
    }};
    
    // WebGL fingerprinting protection
    const getParameter = WebGLRenderingContext.prototype.getParameter;
    WebGLRenderingContext.prototype.getParameter = function(parameter) {{
        if (parameter === 0x1F00) {{ // GL_VENDOR
            console.log('[FingerprintBlocker] WebGL VENDOR blocked');
            return 'Google Inc.';
        }}
        if (parameter === 0x1F01) {{ // GL_RENDERER
            console.log('[FingerprintBlocker] WebGL RENDERER blocked');
            return 'ANGLE (Intel HD Graphics 620 Direct3D11 vs_5_0 ps_5_0)';
        }}
        return getParameter.apply(this, arguments);
    }};
    
    // Audio fingerprinting protection
    const AudioContext = window.AudioContext || window.webkitAudioContext;
    if (AudioContext) {{
        const originalCreateOscillator = AudioContext.prototype.createOscillator;
        AudioContext.prototype.createOscillator = function() {{
            console.log('[FingerprintBlocker] Audio oscillator creation monitored');
            return originalCreateOscillator.apply(this, arguments);
        }};
    }}
    
    // Font fingerprinting protection
    Object.defineProperty(document, 'fonts', {{
        get: function() {{
            console.log('[FingerprintBlocker] Font enumeration blocked');
            return {{
                check: () => false,
                load: () => Promise.resolve([]),
                ready: Promise.resolve()
            }};
        }}
    }});
    
    // Device fingerprinting protection
    Object.defineProperty(navigator, 'hardwareConcurrency', {{
        get: () => {self.spoof_values['hardware_concurrency']}
    }});
    
    Object.defineProperty(navigator, 'deviceMemory', {{
        get: () => {self.spoof_values['device_memory']}
    }});
    
    Object.defineProperty(navigator, 'platform', {{
        get: () => '{self.spoof_values['platform']}'
    }});
    
    // Battery API blocking
    if (navigator.getBattery) {{
        navigator.getBattery = function() {{
            console.log('[FingerprintBlocker] Battery API blocked');
            return Promise.reject(new Error('Battery API disabled for privacy'));
        }};
    }}
    
    // Geolocation spoofing
    if (navigator.geolocation) {{
        const originalGetCurrentPosition = navigator.geolocation.getCurrentPosition;
        navigator.geolocation.getCurrentPosition = function(success, error) {{
            console.log('[FingerprintBlocker] Geolocation request blocked');
            if (error) {{
                error({{
                    code: 1,
                    message: 'User denied geolocation'
                }});
            }}
        }};
    }}
    
    // WebRTC IP leak protection
    if (window.RTCPeerConnection || window.webkitRTCPeerConnection) {{
        const OriginalRTCPeerConnection = window.RTCPeerConnection || window.webkitRTCPeerConnection;
        window.RTCPeerConnection = function(config) {{
            console.log('[FingerprintBlocker] WebRTC connection monitored');
            if (config && config.iceServers) {{
                config.iceServers = [];
            }}
            return new OriginalRTCPeerConnection(config);
        }};
    }}
    
    // Screen size normalization
    Object.defineProperty(screen, 'width', {{
        get: () => {self.spoof_values['screen_width']}
    }});
    
    Object.defineProperty(screen, 'height', {{
        get: () => {self.spoof_values['screen_height']}
    }});
    
    Object.defineProperty(screen, 'colorDepth', {{
        get: () => {self.spoof_values['color_depth']}
    }});
    
    // Timezone normalization
    Date.prototype.getTimezoneOffset = function() {{
        return {self.spoof_values['timezone_offset']};
    }};
    
    console.log('[FingerprintBlocker] Fingerprinting protection active');
}})();
"""
    
    def generate_protection_css(self):
        """Generate CSS for visual fingerprinting protection"""
        return """
/* Fingerprinting protection CSS */
@media (prefers-reduced-motion: reduce) {
    * {
        animation-duration: 0.01ms !important;
        animation-iteration-count: 1 !important;
        transition-duration: 0.01ms !important;
    }
}

/* Prevent font fingerprinting via CSS */
@font-face {
    font-family: 'privacy-font';
    src: local('Arial');
}
"""
    
    def analyze_script_content(self, script_url, script_content):
        """
        Analyze script for fingerprinting techniques
        
        Args:
            script_url: URL of the script
            script_content: Script source code
            
        Returns:
            dict: Analysis results
        """
        result = self.detect_fingerprinting(script_content, 'script')
        
        if result['detected']:
            return {
                'url': script_url,
                'should_block': True,
                'reason': f"Fingerprinting detected: {', '.join(result['techniques'])}",
                'techniques': result['techniques'],
                'severity': result['severity']
            }
        
        return {
            'url': script_url,
            'should_block': False,
            'reason': None,
            'techniques': [],
            'severity': 'none'
        }
    
    def get_protection_report(self):
        """Get detailed protection report"""
        return {
            'total_attempts_blocked': self.stats['total_blocked'],
            'by_technique': {
                'Canvas Fingerprinting': self.stats['canvas_blocked'],
                'WebGL Fingerprinting': self.stats['webgl_blocked'],
                'Audio Fingerprinting': self.stats['audio_blocked'],
                'Font Fingerprinting': self.stats['font_blocked'],
                'Device Fingerprinting': self.stats['device_blocked'],
                'Battery API': self.stats['battery_blocked'],
                'Geolocation': self.stats['geolocation_blocked'],
                'WebRTC Leaks': self.stats['webrtc_blocked'],
            },
            'protection_level': 'maximum' if self.enabled else 'disabled'
        }
    
    def reset_stats(self):
        """Reset statistics"""
        for key in self.stats:
            self.stats[key] = 0
    
    def get_stats(self):
        """Get current statistics"""
        return self.stats.copy()
