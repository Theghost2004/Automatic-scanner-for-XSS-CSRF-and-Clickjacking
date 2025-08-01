"""
Configuration Settings for the Vulnerability Scanner
"""

import os

class ScannerConfig:
    def __init__(self):
        # Target configuration
        self.target_url = None
        self.max_pages = 10
        self.max_forms_per_page = 20
        
        # Browser configuration
        self.headless = True
        self.browser_timeout = 30
        self.page_load_timeout = 30
        self.implicit_wait = 10
        
        # Scanning configuration
        self.xss_enabled = True
        self.csrf_enabled = True
        self.screenshots = False
        self.max_payload_per_field = 5
        
        # Output configuration
        self.verbose = True
        self.output_format = 'console'  # console, json, csv, html
        self.report_file = None
        
        # Performance configuration
        self.delay_between_requests = 1  # seconds
        self.max_concurrent_requests = 1
        self.request_timeout = 10
        
        # Security configuration
        self.user_agent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        self.ignore_ssl_errors = True
        
        # Directory configuration
        self.screenshots_dir = 'screenshots'
        self.reports_dir = 'reports'
        self.logs_dir = 'logs'
        
        # Create directories if they don't exist
        self._create_directories()
    
    def _create_directories(self):
        """Create necessary directories"""
        directories = [
            self.screenshots_dir,
            self.reports_dir,
            self.logs_dir
        ]
        
        for directory in directories:
            os.makedirs(directory, exist_ok=True)
    
    def load_from_env(self):
        """Load configuration from environment variables"""
        self.target_url = os.getenv('TARGET_URL', self.target_url)
        self.headless = os.getenv('HEADLESS', str(self.headless)).lower() == 'true'
        self.screenshots = os.getenv('SCREENSHOTS', str(self.screenshots)).lower() == 'true'
        self.verbose = os.getenv('VERBOSE', str(self.verbose)).lower() == 'true'
        
        # Timeouts
        self.browser_timeout = int(os.getenv('BROWSER_TIMEOUT', self.browser_timeout))
        self.page_load_timeout = int(os.getenv('PAGE_LOAD_TIMEOUT', self.page_load_timeout))
        self.request_timeout = int(os.getenv('REQUEST_TIMEOUT', self.request_timeout))
        
        # Delays
        self.delay_between_requests = float(os.getenv('DELAY_BETWEEN_REQUESTS', self.delay_between_requests))
    
    def get_sample_targets(self):
        """Get list of sample target URLs for testing"""
        return [
            'http://testphp.vulnweb.com/',
            'http://xss-game.appspot.com/',
            'https://httpbin.org/forms/post',
            'http://demo.testfire.net/',
            'https://juice-shop.herokuapp.com/'
        ]
    
    def validate(self):
        """Validate configuration settings"""
        errors = []
        
        if not self.target_url:
            errors.append("Target URL is required")
        
        if self.browser_timeout <= 0:
            errors.append("Browser timeout must be positive")
        
        if self.delay_between_requests < 0:
            errors.append("Delay between requests cannot be negative")
        
        if self.max_pages <= 0:
            errors.append("Max pages must be positive")
        
        return errors
