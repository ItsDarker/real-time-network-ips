"""
Enhanced Privacy Engine - Extends base privacy engine with advanced features
Uses multiple open-source blocklists and content filtering engines
"""

import re
import json
from pathlib import Path
from .privacy_engine import PrivacyEngine

class EnhancedPrivacyEngine(PrivacyEngine):
    """Enhanced privacy engine with uBlock Origin-style filtering"""
    
    def __init__(self, blocklist_dir=None):
        super().__init__()
        
        self.blocklist_dir = Path(blocklist_dir) if blocklist_dir else Path("privacy_data/blocklists")
        
        # uBlock Origin filter lists
        self.ublock_filters = {
            'filters': [],
            'privacy': [],
            'badware': [],
        }
        
        # EasyList filters
        self.easylist_filters = []
        
        # OISD filters
        self.oisd_domains = set()
        
        # Fanboy filters
        self.fanboy_filters = {
            'annoyance': [],
            'cookiemonster': [],
        }
        
        # Advanced filter rules
        self.cosmetic_filters = []  # CSS-based hiding rules
        self.scriptlet_filters = []  # JavaScript injection rules
        self.redirect_rules = {}     # Resource redirect rules
        
    def load_all_blocklists(self):
        """Load all available blocklists"""
        print("Loading enhanced blocklists...")
        
        # Load base blocklists
        self._load_blocklists()
        
        # Load uBlock Origin filters
        self._load_ublock_filters()
        
        # Load EasyList
        self._load_easylist()
        
        # Load OISD
        self._load_oisd()
        
        # Load Fanboy
        self._load_fanboy()
        
        # Compile all domains
        self._compile_blocked_domains()
        
        print(f"Total blocked domains: {len(self.blocked_domains)}")
        print(f"uBlock filters: {sum(len(v) for v in self.ublock_filters.values())}")
        print(f"EasyList filters: {len(self.easylist_filters)}")
        print(f"OISD domains: {len(self.oisd_domains)}")
    
    def _load_ublock_filters(self):
        """Load uBlock Origin filter lists"""
        ublock_files = {
            'filters': self.blocklist_dir / 'ublock_filters.txt',
            'privacy': self.blocklist_dir / 'ublock_privacy.txt',
            'badware': self.blocklist_dir / 'ublock_badware.txt',
        }
        
        for filter_type, filepath in ublock_files.items():
            if filepath.exists():
                try:
                    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                        lines = f.readlines()
                        
                    for line in lines:
                        line = line.strip()
                        
                        # Skip comments and empty lines
                        if not line or line.startswith('!') or line.startswith('#'):
                            continue
                        
                        # Parse filter rule
                        rule = self._parse_filter_rule(line)
                        if rule:
                            self.ublock_filters[filter_type].append(rule)
                            
                            # Extract domain if present
                            if 'domain' in rule:
                                self.blocked_domains.add(rule['domain'])
                    
                    print(f"  Loaded {len(self.ublock_filters[filter_type])} {filter_type} filters")
                except Exception as e:
                    print(f"  Error loading {filter_type}: {e}")
    
    def _load_easylist(self):
        """Load EasyList filters"""
        easylist_file = self.blocklist_dir / 'easylist.txt'
        
        if easylist_file.exists():
            try:
                with open(easylist_file, 'r', encoding='utf-8', errors='ignore') as f:
                    lines = f.readlines()
                
                for line in lines:
                    line = line.strip()
                    
                    if not line or line.startswith('!') or line.startswith('['):
                        continue
                    
                    # Parse EasyList rule
                    rule = self._parse_filter_rule(line)
                    if rule:
                        self.easylist_filters.append(rule)
                        
                        if 'domain' in rule:
                            self.blocked_domains.add(rule['domain'])
                
                print(f"  Loaded {len(self.easylist_filters)} EasyList filters")
            except Exception as e:
                print(f"  Error loading EasyList: {e}")
    
    def _load_oisd(self):
        """Load OISD blocklist"""
        oisd_files = [
            self.blocklist_dir / 'oisd_basic.txt',
            self.blocklist_dir / 'oisd_full.txt',
        ]
        
        for oisd_file in oisd_files:
            if oisd_file.exists():
                try:
                    with open(oisd_file, 'r', encoding='utf-8', errors='ignore') as f:
                        lines = f.readlines()
                    
                    for line in lines:
                        line = line.strip()
                        
                        # OISD format: ||domain^
                        if line.startswith('||') and line.endswith('^'):
                            domain = line[2:-1]
                            self.oisd_domains.add(domain)
                            self.blocked_domains.add(domain)
                        elif line and not line.startswith('#'):
                            # Plain domain format
                            self.oisd_domains.add(line)
                            self.blocked_domains.add(line)
                    
                    print(f"  Loaded {oisd_file.name}: {len(self.oisd_domains)} domains")
                except Exception as e:
                    print(f"  Error loading OISD: {e}")
    
    def _load_fanboy(self):
        """Load Fanboy filter lists"""
        fanboy_files = {
            'annoyance': self.blocklist_dir / 'fanboy_annoyance.txt',
            'cookiemonster': self.blocklist_dir / 'fanboy_cookiemonster.txt',
        }
        
        for filter_type, filepath in fanboy_files.items():
            if filepath.exists():
                try:
                    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                        lines = f.readlines()
                    
                    for line in lines:
                        line = line.strip()
                        
                        if not line or line.startswith('!') or line.startswith('['):
                            continue
                        
                        # Check if it's a cosmetic filter (contains ##)
                        if '##' in line:
                            self.cosmetic_filters.append(line)
                        else:
                            rule = self._parse_filter_rule(line)
                            if rule:
                                self.fanboy_filters[filter_type].append(rule)
                                
                                if 'domain' in rule:
                                    self.blocked_domains.add(rule['domain'])
                    
                    print(f"  Loaded {len(self.fanboy_filters[filter_type])} Fanboy {filter_type} filters")
                except Exception as e:
                    print(f"  Error loading Fanboy {filter_type}: {e}")
    
    def _parse_filter_rule(self, rule_text):
        """
        Parse AdBlock-style filter rule
        
        Returns:
            dict: Parsed rule with type, pattern, options
        """
        try:
            # Skip cosmetic filters
            if '##' in rule_text or '#@#' in rule_text:
                return None
            
            # Remove whitespace
            rule_text = rule_text.strip()
            
            # Parse exception rules (@@)
            is_exception = rule_text.startswith('@@')
            if is_exception:
                rule_text = rule_text[2:]
            
            # Parse options ($)
            options = {}
            if '$' in rule_text:
                parts = rule_text.split('$')
                rule_text = parts[0]
                options_text = parts[1]
                
                for opt in options_text.split(','):
                    if '=' in opt:
                        key, value = opt.split('=', 1)
                        options[key] = value
                    else:
                        options[opt] = True
            
            # Extract domain
            domain = self._extract_domain_from_filter(rule_text)
            
            if not domain:
                return None
            
            return {
                'pattern': rule_text,
                'domain': domain,
                'is_exception': is_exception,
                'options': options,
                'type': self._get_filter_type(options)
            }
        except Exception as e:
            return None
    
    def _get_filter_type(self, options):
        """Determine filter type from options"""
        if 'script' in options:
            return 'script'
        elif 'image' in options:
            return 'image'
        elif 'stylesheet' in options:
            return 'css'
        elif 'xmlhttprequest' in options:
            return 'xhr'
        elif 'subdocument' in options:
            return 'iframe'
        else:
            return 'general'
    
    def should_block_resource(self, url, resource_type='general'):
        """
        Advanced resource blocking check using filter rules
        
        Args:
            url: Resource URL
            resource_type: Type of resource (script, image, xhr, etc.)
            
        Returns:
            tuple: (should_block, reason, filter_list)
        """
        # Check base domain blocking
        from urllib.parse import urlparse
        parsed = urlparse(url)
        domain = parsed.netloc
        
        # Check against all filter lists
        for filter_list_name, filters in [
            ('uBlock-filters', self.ublock_filters.get('filters', [])),
            ('uBlock-privacy', self.ublock_filters.get('privacy', [])),
            ('uBlock-badware', self.ublock_filters.get('badware', [])),
            ('EasyList', self.easylist_filters),
        ]:
            for rule in filters:
                if self._matches_filter_rule(url, rule, resource_type):
                    if not rule.get('is_exception'):
                        return True, f"Blocked by {filter_list_name}", filter_list_name
        
        # Check Fanboy filters
        for filter_type, filters in self.fanboy_filters.items():
            for rule in filters:
                if self._matches_filter_rule(url, rule, resource_type):
                    if not rule.get('is_exception'):
                        return True, f"Blocked by Fanboy-{filter_type}", f"Fanboy-{filter_type}"
        
        # Check base domain blocking
        should_block, reason = self.should_block_domain(domain)
        if should_block:
            return True, reason, "Domain blocklist"
        
        return False, None, None
    
    def _matches_filter_rule(self, url, rule, resource_type):
        """Check if URL matches filter rule"""
        try:
            # Check resource type
            if rule.get('type') != 'general' and rule.get('type') != resource_type:
                return False
            
            pattern = rule.get('pattern', '')
            
            # Convert AdBlock pattern to regex
            regex_pattern = pattern
            regex_pattern = regex_pattern.replace('.', r'\.')
            regex_pattern = regex_pattern.replace('*', '.*')
            regex_pattern = regex_pattern.replace('^', r'[/:\?&=]')
            regex_pattern = regex_pattern.replace('||', r'^https?://([^/]+\.)?')
            regex_pattern = regex_pattern.replace('|', r'^|$')
            
            return bool(re.search(regex_pattern, url, re.IGNORECASE))
        except:
            return False
    
    def get_cosmetic_filters_for_domain(self, domain):
        """Get CSS cosmetic filters for a specific domain"""
        relevant_filters = []
        
        for filter_rule in self.cosmetic_filters:
            # Parse cosmetic filter: domain1,domain2##selector
            if '##' in filter_rule:
                parts = filter_rule.split('##')
                if len(parts) == 2:
                    domains_part = parts[0]
                    selector = parts[1]
                    
                    # Check if applies to all domains or specific domain
                    if not domains_part or domain in domains_part:
                        relevant_filters.append(selector)
        
        return relevant_filters
    
    def generate_cosmetic_css(self, domain):
        """Generate CSS to hide elements based on cosmetic filters"""
        selectors = self.get_cosmetic_filters_for_domain(domain)
        
        if not selectors:
            return ""
        
        css = "/* Cosmetic filters */\n"
        for selector in selectors:
            css += f"{selector} {{ display: none !important; }}\n"
        
        return css
