"""
Privacy Protection Engine - Core privacy and tracking protection system
Implements tracker blocking, DNS sinkhole, and privacy controls
"""

import threading
import time
import requests
import json
import os
from datetime import datetime, timedelta
from collections import defaultdict
import re

class PrivacyEngine:
    """Core engine for privacy protection and tracker blocking"""
    
    def __init__(self):
        self.enabled = True
        self.tracker_lists = {
            'easyprivacy': [],
            'duckduckgo': [],
            'disconnect': []
        }
        self.blocked_domains = set()
        self.tracking_patterns = []
        self.last_update = None
        self.update_interval = timedelta(hours=24)
        self.lock = threading.Lock()
        
        # Statistics tracking
        self.stats = {
            'trackers_blocked': 0,
            'domains_flagged': 0,
            'gpc_signals_sent': 0,
            'cookie_banners_suppressed': 0,
            'fingerprint_attempts_blocked': 0,
            'telemetry_connections_blocked': 0
        }
        
        # Domain categories
        self.category_map = defaultdict(set)
        
        # URL tracking parameter patterns to strip
        self.tracking_params = [
            'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content',
            'fbclid', 'gclid', 'msclkid', '_ga', 'mc_eid', 'mc_cid',
            'dclid', 'gbraid', 'wbraid', '_hsenc', '_hsmi', 'vero_id',
            'yclid', 'twclid', 'rb_clickid'
        ]
        
        # Fingerprinting script patterns
        self.fingerprint_patterns = [
            r'fingerprint',
            r'canvas.*tracking',
            r'webgl.*tracking',
            r'font.*detect',
            r'audio.*context.*tracking',
            r'client.*identifier',
            r'device.*fingerprint'
        ]
        
        # Initialize blocklists
        self._load_blocklists()
        
    def _load_blocklists(self):
        """Load and update tracker blocklists from multiple sources"""
        try:
            # EasyPrivacy list
            self._load_easyprivacy()
            
            # DuckDuckGo Tracker Radar
            self._load_duckduckgo_trackers()
            
            # Disconnect list
            self._load_disconnect_list()
            
            # Update timestamp
            self.last_update = datetime.now()
            
            # Compile all blocked domains
            self._compile_blocked_domains()
            
        except Exception as e:
            print(f"Error loading blocklists: {e}")
            # Load from cache if available
            self._load_cached_blocklists()
    
    def _load_easyprivacy(self):
        """Load EasyPrivacy list"""
        try:
            url = "https://easylist.to/easylist/easyprivacy.txt"
            response = requests.get(url, timeout=30)
            if response.status_code == 200:
                lines = response.text.split('\n')
                for line in lines:
                    line = line.strip()
                    if line and not line.startswith('!') and not line.startswith('['):
                        # Extract domain from filter rule
                        domain = self._extract_domain_from_filter(line)
                        if domain:
                            self.tracker_lists['easyprivacy'].append(domain)
                            self.category_map['analytics'].add(domain)
                
                print(f"Loaded {len(self.tracker_lists['easyprivacy'])} EasyPrivacy rules")
        except Exception as e:
            print(f"Error loading EasyPrivacy: {e}")
    
    def _load_duckduckgo_trackers(self):
        """Load DuckDuckGo Tracker Radar list"""
        try:
            url = "https://raw.githubusercontent.com/duckduckgo/tracker-radar/main/domains/US/most_common_trackers.json"
            response = requests.get(url, timeout=30)
            if response.status_code == 200:
                data = json.loads(response.text)
                for tracker in data:
                    domain = tracker.get('domain', '')
                    if domain:
                        self.tracker_lists['duckduckgo'].append(domain)
                        categories = tracker.get('categories', [])
                        for cat in categories:
                            self.category_map[cat.lower()].add(domain)
                
                print(f"Loaded {len(self.tracker_lists['duckduckgo'])} DuckDuckGo trackers")
        except Exception as e:
            print(f"Error loading DuckDuckGo trackers: {e}")
            # Load from embedded fallback list
            self._load_duckduckgo_fallback()
    
    def _load_duckduckgo_fallback(self):
        """Load embedded DuckDuckGo tracker list as fallback"""
        common_trackers = [
            'google-analytics.com', 'googletagmanager.com', 'doubleclick.net',
            'facebook.com', 'facebook.net', 'connect.facebook.net',
            'analytics.twitter.com', 'ads-twitter.com',
            'scorecardresearch.com', 'chartbeat.com', 'newrelic.com',
            'hotjar.com', 'mouseflow.com', 'luckyorange.com',
            'crazyegg.com', 'optimizely.com', 'segment.com',
            'mixpanel.com', 'amplitude.com', 'heap.io',
            'quantserve.com', 'amazon-adsystem.com', 'googlesyndication.com',
            'adnxs.com', 'adsrvr.org', 'advertising.com',
            'taboola.com', 'outbrain.com', 'criteo.com',
            # Additional common trackers
            'ads.doubleclick.net', 'www.google-analytics.com',
            'stats.g.doubleclick.net', 'pixel.facebook.com',
        ]
        self.tracker_lists['duckduckgo'] = common_trackers
        for domain in common_trackers:
            self.category_map['advertising'].add(domain)
    
    def _load_disconnect_list(self):
        """Load Disconnect tracking protection list"""
        try:
            url = "https://raw.githubusercontent.com/disconnectme/disconnect-tracking-protection/master/services.json"
            response = requests.get(url, timeout=30)
            if response.status_code == 200:
                data = json.loads(response.text)
                categories = data.get('categories', {})
                
                for category_name, category_data in categories.items():
                    for entry in category_data:
                        for company, details in entry.items():
                            domains = details.get('http://www.disconnect.me/disconnect', [])
                            for domain in domains:
                                self.tracker_lists['disconnect'].append(domain)
                                self.category_map[category_name.lower()].add(domain)
                
                print(f"Loaded {len(self.tracker_lists['disconnect'])} Disconnect trackers")
        except Exception as e:
            print(f"Error loading Disconnect list: {e}")
    
    def _extract_domain_from_filter(self, filter_rule):
        """Extract domain from AdBlock-style filter rule"""
        # Remove filter prefixes
        rule = filter_rule.lstrip('||').lstrip('@@||').lstrip('|')
        
        # Remove path and query components
        if '/' in rule:
            rule = rule.split('/')[0]
        if '^' in rule:
            rule = rule.split('^')[0]
        if '$' in rule:
            rule = rule.split('$')[0]
        
        # Check if it looks like a domain
        if '.' in rule and not rule.startswith('.') and len(rule) > 3:
            return rule.strip()
        return None
    
    def _compile_blocked_domains(self):
        """Compile all tracker domains into a single set"""
        with self.lock:
            self.blocked_domains.clear()
            for list_name, domains in self.tracker_lists.items():
                self.blocked_domains.update(domains)
            
            # Ensure critical tracking domains are always included
            critical_trackers = {
                'google-analytics.com', 'www.google-analytics.com',
                'googletagmanager.com', 'doubleclick.net',
                'ads.doubleclick.net', 'stats.g.doubleclick.net',
                'connect.facebook.net', 'pixel.facebook.com',
                'analytics.twitter.com', 'scorecardresearch.com',
            }
            self.blocked_domains.update(critical_trackers)
            
            print(f"Total blocked domains: {len(self.blocked_domains)}")
    
    def _load_cached_blocklists(self):
        """Load blocklists from local cache"""
        cache_file = "blocklist_cache.json"
        if os.path.exists(cache_file):
            try:
                with open(cache_file, 'r') as f:
                    cache_data = json.load(f)
                    self.tracker_lists = cache_data.get('tracker_lists', {})
                    self.blocked_domains = set(cache_data.get('blocked_domains', []))
                    self.category_map = defaultdict(set, cache_data.get('category_map', {}))
                    print(f"Loaded {len(self.blocked_domains)} domains from cache")
            except Exception as e:
                print(f"Error loading cache: {e}")
    
    def save_blocklists_cache(self):
        """Save blocklists to local cache"""
        cache_file = "blocklist_cache.json"
        try:
            cache_data = {
                'tracker_lists': self.tracker_lists,
                'blocked_domains': list(self.blocked_domains),
                'category_map': {k: list(v) for k, v in self.category_map.items()},
                'last_update': self.last_update.isoformat() if self.last_update else None
            }
            with open(cache_file, 'w') as f:
                json.dump(cache_data, f)
        except Exception as e:
            print(f"Error saving cache: {e}")
    
    def should_block_domain(self, domain):
        """
        Check if a domain should be blocked
        
        Args:
            domain (str): Domain to check
            
        Returns:
            tuple: (should_block, reason)
        """
        if not self.enabled:
            return False, None
        
        domain = domain.lower().strip()
        
        # Whitelist major legitimate domains to prevent false positives
        whitelist = {
            'google.com', 'youtube.com', 'facebook.com', 'twitter.com',
            'github.com', 'stackoverflow.com', 'wikipedia.org',
            'amazon.com', 'microsoft.com', 'apple.com',
            'reddit.com', 'linkedin.com', 'netflix.com'
        }
        
        # Extract base domain (e.g., example.com from sub.example.com)
        parts = domain.split('.')
        if len(parts) >= 2:
            base_domain = '.'.join(parts[-2:])
            if base_domain in whitelist:
                return False, None
        
        # Direct match
        if domain in self.blocked_domains:
            self.stats['trackers_blocked'] += 1
            return True, "Direct tracker match"
        
        # Check subdomains - but only if not a whitelisted base
        for i in range(len(parts)):
            parent_domain = '.'.join(parts[i:])
            if parent_domain in self.blocked_domains:
                # Make sure it's actually a tracking subdomain
                # (e.g., analytics.google.com is tracking, but google.com itself is not)
                if len(parts) > i + 2:  # Has subdomain prefix
                    self.stats['trackers_blocked'] += 1
                    return True, f"Subdomain of blocked tracker: {parent_domain}"
        
        return False, None
    
    def strip_tracking_parameters(self, url):
        """
        Remove tracking parameters from URL
        
        Args:
            url (str): URL to clean
            
        Returns:
            str: Cleaned URL
        """
        if '?' not in url:
            return url
        
        base_url, query = url.split('?', 1)
        params = query.split('&')
        
        cleaned_params = []
        for param in params:
            param_name = param.split('=')[0]
            if param_name not in self.tracking_params:
                cleaned_params.append(param)
        
        if cleaned_params:
            return base_url + '?' + '&'.join(cleaned_params)
        else:
            return base_url
    
    def is_fingerprinting_attempt(self, content):
        """
        Detect fingerprinting attempts in content
        
        Args:
            content (str): Content to analyze
            
        Returns:
            bool: True if fingerprinting detected
        """
        content_lower = content.lower()
        
        for pattern in self.fingerprint_patterns:
            if re.search(pattern, content_lower):
                self.stats['fingerprint_attempts_blocked'] += 1
                return True
        
        return False
    
    def get_category(self, domain):
        """
        Get category for a domain
        
        Args:
            domain (str): Domain to categorize
            
        Returns:
            list: List of categories
        """
        categories = []
        for cat, domains in self.category_map.items():
            if domain in domains:
                categories.append(cat)
        return categories if categories else ['unknown']
    
    def update_blocklists_if_needed(self):
        """Update blocklists if the update interval has passed"""
        if self.last_update is None or datetime.now() - self.last_update > self.update_interval:
            print("Updating tracker blocklists...")
            self._load_blocklists()
            self.save_blocklists_cache()
    
    def get_stats(self):
        """Get current statistics"""
        return self.stats.copy()
    
    def reset_stats(self):
        """Reset statistics"""
        for key in self.stats:
            self.stats[key] = 0
