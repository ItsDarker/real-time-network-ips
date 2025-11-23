"""
Fingerprint Detector - Detects potential browser fingerprinting attempts
"""

class FingerprintDetector:
    """
    Detects potential browser fingerprinting attempts by looking for common
    fingerprinting libraries and techniques in packet payloads.
    """

    def __init__(self):
        self.signatures = [
            # Common fingerprinting libraries
            b"fingerprint.js",
            b"fingerprint2.js",
            b"client.js",
            b"evercookie",
            b"panopticlick",
            b"amiunique",

            # Canvas fingerprinting
            b"canvas.toDataURL",
            b"getImageData",
            b"measureText",

            # WebGL fingerprinting
            b"webgl.getParameter",
            b"getExtension",
            b"getSupportedExtensions",

            # Audio fingerprinting
            b"createOscillator",
            b"createAnalyser",
            b"getFloatFrequencyData",
        ]

    def analyze_packet(self, packet):
        """
        Analyze a packet for signs of fingerprinting.

        Args:
            packet: Scapy packet object.

        Returns:
            A dictionary with information about the detected fingerprinting attempt,
            or None if no fingerprinting is detected.
        """
        if not hasattr(packet, 'load'):
            return None

        payload = packet.load

        detected_signatures = []
        for sig in self.signatures:
            if sig in payload:
                detected_signatures.append(sig.decode('utf-8'))

        if detected_signatures:
            return {
                "is_fingerprinting": True,
                "detected_signatures": detected_signatures,
                "threat_level": "medium",
                "description": "Potential browser fingerprinting attempt detected."
            }

        return None
