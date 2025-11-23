"""
GeoLocator - IP Geolocation Services
"""

import requests
from functools import lru_cache
import config


class GeoLocator:
    """Provides IP geolocation services"""

    def __init__(self):
        self.api_url = config.GEOIP_API_URL
        self.cache = {}

    @lru_cache(maxsize=1000)
    def get_location(self, ip_address):
        """
        Get geolocation information for an IP address

        Args:
            ip_address (str): IP address to lookup

        Returns:
            dict: Location information or None
        """
        # Check cache
        if ip_address in self.cache:
            return self.cache[ip_address]

        try:
            url = self.api_url.format(ip_address)
            response = requests.get(url, timeout=5)

            if response.status_code == 200:
                data = response.json()

                if data.get('status') == 'success':
                    location = {
                        'ip': ip_address,
                        'country': data.get('country', 'Unknown'),
                        'country_code': data.get('countryCode', 'N/A'),
                        'region': data.get('regionName', 'Unknown'),
                        'region_code': data.get('region', 'N/A'),
                        'city': data.get('city', 'Unknown'),
                        'zip': data.get('zip', 'N/A'),
                        'lat': data.get('lat', 0),
                        'lon': data.get('lon', 0),
                        'timezone': data.get('timezone', 'Unknown'),
                        'isp': data.get('isp', 'Unknown'),
                        'org': data.get('org', 'Unknown'),
                        'as': data.get('as', 'N/A')
                    }

                    # Cache the result
                    self.cache[ip_address] = location
                    return location

        except Exception as e:
            print(f"Geolocation error for {ip_address}: {e}")

        return None

    def calculate_distance(self, loc1, loc2):
        """
        Calculate approximate distance between two locations

        Args:
            loc1 (dict): First location with 'lat' and 'lon'
            loc2 (dict): Second location with 'lat' and 'lon'

        Returns:
            float: Distance in kilometers
        """
        if not loc1 or not loc2:
            return None

        try:
            from math import radians, sin, cos, sqrt, atan2

            lat1 = radians(loc1['lat'])
            lon1 = radians(loc1['lon'])
            lat2 = radians(loc2['lat'])
            lon2 = radians(loc2['lon'])

            # Haversine formula
            dlat = lat2 - lat1
            dlon = lon2 - lon1

            a = sin(dlat/2)**2 + cos(lat1) * cos(lat2) * sin(dlon/2)**2
            c = 2 * atan2(sqrt(a), sqrt(1-a))

            # Earth radius in kilometers
            radius = 6371

            distance = radius * c
            return round(distance, 2)

        except Exception as e:
            print(f"Distance calculation error: {e}")
            return None

    def get_location_string(self, location):
        """
        Get formatted location string

        Args:
            location (dict): Location data

        Returns:
            str: Formatted location string
        """
        if not location:
            return "Unknown"

        parts = []
        if location.get('city'):
            parts.append(location['city'])
        if location.get('region'):
            parts.append(location['region'])
        if location.get('country'):
            parts.append(location['country'])

        return ', '.join(parts) if parts else "Unknown"
