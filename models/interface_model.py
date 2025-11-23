"""
Interface Model - Data structure for network interface information
"""


class InterfaceModel:
    """Data model for network interfaces"""

    def __init__(self, **kwargs):
        self.name = kwargs.get('name', '')
        self.ip = kwargs.get('ip')
        self.mac = kwargs.get('mac')
        self.netmask = kwargs.get('netmask')
        self.description = kwargs.get('description')
        self.is_up = kwargs.get('is_up', False)

    def to_dict(self):
        """Convert interface to dictionary"""
        return {
            'name': self.name,
            'ip': self.ip,
            'mac': self.mac,
            'netmask': self.netmask,
            'description': self.description,
            'is_up': self.is_up
        }

    def get_display_name(self):
        """Get display name for interface"""
        name = self.name
        if self.ip:
            name += f" - {self.ip}"
        if self.description:
            name += f" ({self.description})"
        return name

    def __str__(self):
        return self.get_display_name()

    def __repr__(self):
        return f"InterfaceModel(name={self.name}, ip={self.ip})"
