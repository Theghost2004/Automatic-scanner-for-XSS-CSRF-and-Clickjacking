"""
Browser Manager Module
Handles WebDriver initialization and management
"""

import os
import logging
from selenium import webdriver
from selenium.webdriver.chrome.options import Options as ChromeOptions
from selenium.webdriver.firefox.options import Options as FirefoxOptions
from selenium.webdriver.chrome.service import Service as ChromeService
from selenium.webdriver.firefox.service import Service as FirefoxService
from webdriver_manager.chrome import ChromeDriverManager
from webdriver_manager.firefox import GeckoDriverManager
from colorama import Fore, Style

class BrowserManager:
    def __init__(self, config):
        self.config = config
        self.driver = None
        self.browser_type = self._detect_available_browser()
        
    def _detect_available_browser(self):
        """Detect which browser is available"""
        # Try Firefox first for better Replit compatibility
        try:
            GeckoDriverManager().install()
            return 'firefox'
        except Exception:
            try:
                # Try Chrome as fallback
                ChromeDriverManager().install()
                return 'chrome'
            except Exception:
                raise Exception("No compatible browser found. Please install Chrome or Firefox.")
    
    def get_driver(self):
        """Initialize and return WebDriver instance"""
        if self.driver is None:
            self.driver = self._create_driver()
        return self.driver
    
    def _create_driver(self):
        """Create WebDriver instance based on available browser"""
        print(f"{Fore.CYAN}🌐 Initializing {self.browser_type.title()} WebDriver...{Style.RESET_ALL}")
        
        if self.browser_type == 'chrome':
            return self._create_chrome_driver()
        elif self.browser_type == 'firefox':
            return self._create_firefox_driver()
        else:
            raise Exception(f"Unsupported browser type: {self.browser_type}")
    
    def _create_chrome_driver(self):
        """Create Chrome WebDriver instance"""
        try:
            chrome_options = ChromeOptions()
            
            # Enhanced Replit compatibility options
            chrome_options.add_argument('--headless=new')  # New headless mode
            chrome_options.add_argument('--no-sandbox')
            chrome_options.add_argument('--disable-dev-shm-usage')
            chrome_options.add_argument('--disable-gpu')
            chrome_options.add_argument('--disable-web-security')
            chrome_options.add_argument('--allow-running-insecure-content')
            chrome_options.add_argument('--disable-features=VizDisplayCompositor')
            chrome_options.add_argument('--disable-extensions')
            chrome_options.add_argument('--disable-plugins')
            chrome_options.add_argument('--disable-images')

            chrome_options.add_argument('--disable-background-timer-throttling')
            chrome_options.add_argument('--disable-backgrounding-occluded-windows')
            chrome_options.add_argument('--disable-renderer-backgrounding')
            chrome_options.add_argument('--single-process')
            
            # Window size
            chrome_options.add_argument('--window-size=1920,1080')
            
            # User agent
            chrome_options.add_argument('--user-agent=Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36')
            
            # Disable logging
            chrome_options.add_argument('--log-level=3')
            chrome_options.add_experimental_option('excludeSwitches', ['enable-logging'])
            chrome_options.add_experimental_option('useAutomationExtension', False)
            
            # Create service with error handling
            try:
                service = ChromeService(ChromeDriverManager().install())
            except Exception as service_error:
                logging.error(f"ChromeDriverManager failed: {service_error}")
                # Try system chromedriver
                service = ChromeService()
            
            # Create driver
            driver = webdriver.Chrome(service=service, options=chrome_options)
            
            # Set timeouts
            driver.implicitly_wait(10)
            driver.set_page_load_timeout(30)
            
            return driver
            
        except Exception as e:
            logging.error(f"Error creating Chrome driver: {str(e)}")
            raise
    
    def _create_firefox_driver(self):
        """Create Firefox WebDriver instance"""
        try:
            firefox_options = FirefoxOptions()
            
            # Basic options
            if self.config.headless:
                firefox_options.add_argument('--headless')
            
            # Security and performance options
            firefox_options.add_argument('--no-sandbox')
            firefox_options.add_argument('--disable-dev-shm-usage')
            
            # Window size
            firefox_options.add_argument('--width=1920')
            firefox_options.add_argument('--height=1080')
            
            # Preferences
            firefox_options.set_preference('dom.webnotifications.enabled', False)
            firefox_options.set_preference('media.volume_scale', '0.0')
            firefox_options.set_preference('security.tls.insecure_fallback_hosts', '*')
            firefox_options.set_preference('security.tls.hello_downgrade_check', False)
            
            # Create service
            service = FirefoxService(GeckoDriverManager().install())
            
            # Create driver
            driver = webdriver.Firefox(service=service, options=firefox_options)
            
            # Set timeouts
            driver.implicitly_wait(10)
            driver.set_page_load_timeout(30)
            
            return driver
            
        except Exception as e:
            logging.error(f"Error creating Firefox driver: {str(e)}")
            raise
    
    def quit(self):
        """Quit the WebDriver instance"""
        if self.driver:
            try:
                self.driver.quit()
                print(f"{Fore.YELLOW}🔚 Browser session closed{Style.RESET_ALL}")
            except Exception as e:
                logging.error(f"Error quitting driver: {str(e)}")
            finally:
                self.driver = None
    
    def take_screenshot(self, filename):
        """Take a screenshot of the current page"""
        if self.driver:
            try:
                # Create screenshots directory if it doesn't exist
                os.makedirs('screenshots', exist_ok=True)
                
                screenshot_path = f"screenshots/{filename}.png"
                self.driver.save_screenshot(screenshot_path)
                return screenshot_path
            except Exception as e:
                logging.error(f"Error taking screenshot: {str(e)}")
                return None
        return None
    
    def get_page_source(self):
        """Get the current page source"""
        if self.driver:
            try:
                return self.driver.page_source
            except Exception as e:
                logging.error(f"Error getting page source: {str(e)}")
                return None
        return None
    
    def execute_script(self, script):
        """Execute JavaScript in the browser"""
        if self.driver:
            try:
                return self.driver.execute_script(script)
            except Exception as e:
                logging.error(f"Error executing script: {str(e)}")
                return None
        return None
