"""
Packet Model - Data structure for packet information
"""

from datetime import datetime


class PacketModel:
    """Data model for network packets"""

    def __init__(self, **kwargs):
        self.number = kwargs.get('number', 0)
        self.timestamp = kwargs.get('timestamp', datetime.now().timestamp())
        self.time = kwargs.get('time', datetime.now().strftime('%H:%M:%S.%f')[:-3])
        self.src = kwargs.get('src', 'N/A')
        self.dst = kwargs.get('dst', 'N/A')
        self.protocol = kwargs.get('protocol', 'Unknown')
        self.length = kwargs.get('length', 0)
        self.info = kwargs.get('info', '')
        self.direction = kwargs.get('direction', 'unknown')
        self.src_port = kwargs.get('src_port')
        self.dst_port = kwargs.get('dst_port')
        self.flags = kwargs.get('flags')
        self.ttl = kwargs.get('ttl')
        self.raw_packet = kwargs.get('raw_packet')

    def to_dict(self):
        """Convert packet to dictionary"""
        return {
            'number': self.number,
            'timestamp': self.timestamp,
            'time': self.time,
            'src': self.src,
            'dst': self.dst,
            'protocol': self.protocol,
            'length': self.length,
            'info': self.info,
            'direction': self.direction,
            'src_port': self.src_port,
            'dst_port': self.dst_port,
            'flags': self.flags,
            'ttl': self.ttl
        }

    def to_text(self):
        """Convert packet to text format for export"""
        lines = [
            f"Packet #{self.number}",
            f"Time: {self.time}",
            f"Source: {self.src}" + (f":{self.src_port}" if self.src_port else ""),
            f"Destination: {self.dst}" + (f":{self.dst_port}" if self.dst_port else ""),
            f"Protocol: {self.protocol}",
            f"Length: {self.length} bytes",
            f"Direction: {self.direction}",
            f"Info: {self.info}",
        ]

        if self.flags:
            lines.append(f"Flags: {self.flags}")
        if self.ttl:
            lines.append(f"TTL: {self.ttl}")

        return '\n'.join(lines)

    def __str__(self):
        return f"Packet #{self.number}: {self.src} -> {self.dst} [{self.protocol}]"

    def __repr__(self):
        return f"PacketModel(number={self.number}, protocol={self.protocol})"
