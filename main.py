#!/usr/bin/env python3
"""
Advanced XSS & CSRF Vulnerability Scanner
A fully automated security testing tool for web applications
Author: Kartik Rawal
"""

import os
import sys
import argparse
import logging
from scanner.xss_scanner import XSSScanner
from scanner.csrf_scanner import CSRFScanner
from scanner.form_discovery import FormDiscovery
from utils.browser_manager import BrowserManager
from utils.reporter import Reporter
from config.settings import ScannerConfig
import colorama
from colorama import Fore, Style

def print_banner():
    """Print the application banner"""
    banner = f"""
{Fore.CYAN}⚔️  Advanced XSS, CSRF & Clickjacking Vulnerability Scanner{Style.RESET_ALL}
{Fore.GREEN}========================================================{Style.RESET_ALL}
{Fore.YELLOW}A fully automated security testing tool{Style.RESET_ALL}
{Fore.RED}⚠️  For educational and authorized testing only!{Style.RESET_ALL}
{Fore.GREEN}========================================================{Style.RESET_ALL}
"""
    print(banner)

def main():
    """Main function to run the vulnerability scanner"""
    colorama.init()
    print_banner()
    
    parser = argparse.ArgumentParser(description='Advanced XSS, CSRF & Clickjacking Vulnerability Scanner')
    parser.add_argument('--url', '-u', type=str, help='Target URL to scan')
    parser.add_argument('--mode', '-m', choices=['xss', 'csrf', 'both'], default='both',
                       help='Scan mode: xss, csrf, or both (default: both)')
    parser.add_argument('--headless', action='store_true', default=True,
                       help='Run browser in headless mode (default: True)')
    parser.add_argument('--output', '-o', type=str, help='Output file for results')
    parser.add_argument('--screenshots', action='store_true',
                       help='Take screenshots of vulnerable pages')
    parser.add_argument('--web-ui', action='store_true',
                       help='Start web interface on port 5000')
    
    args = parser.parse_args()
    
    # Start web UI if requested
    if args.web_ui:
        print(f"{Fore.GREEN}Starting web interface on http://0.0.0.0:5000{Style.RESET_ALL}")
        from web_ui import app
        app.run(host='0.0.0.0', port=5000, debug=True)
        return
    
    # Get target URL
    target_url = args.url or input(f"{Fore.YELLOW}Enter target URL: {Style.RESET_ALL}")
    
    if not target_url:
        print(f"{Fore.RED}Error: No target URL provided{Style.RESET_ALL}")
        return
    
    # Validate URL format
    if not target_url.startswith(('http://', 'https://')):
        target_url = 'http://' + target_url
    
    config = ScannerConfig()
    config.target_url = target_url
    config.headless = args.headless
    config.screenshots = args.screenshots
    
    print(f"{Fore.CYAN}🎯 Target URL: {target_url}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}🔍 Scan Mode: {args.mode.upper()}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}🖥️  Headless: {args.headless}{Style.RESET_ALL}")
    print()
    
    browser_manager = None
    try:
        # Initialize browser manager
        browser_manager = BrowserManager(config)
        driver = browser_manager.get_driver()
        
        # Initialize form discovery
        form_discovery = FormDiscovery(driver)
        
        # Initialize reporter
        reporter = Reporter(args.output)
        
        print(f"{Fore.YELLOW}📋 Discovering forms...{Style.RESET_ALL}")
        forms = form_discovery.discover_forms(target_url)
        
        if not forms:
            print(f"{Fore.RED}❌ No forms found on the target URL{Style.RESET_ALL}")
            return
        
        print(f"{Fore.GREEN}✅ Found {len(forms)} form(s){Style.RESET_ALL}")
        
        # Run XSS scanner
        if args.mode in ['xss', 'both']:
            print(f"\n{Fore.YELLOW}🔍 Starting XSS vulnerability scan...{Style.RESET_ALL}")
            xss_scanner = XSSScanner(driver, config)
            xss_results = xss_scanner.scan_forms(forms)
            reporter.add_results('xss', xss_results)
        
        # Run CSRF scanner
        if args.mode in ['csrf', 'both']:
            print(f"\n{Fore.YELLOW}🔒 Starting CSRF vulnerability scan...{Style.RESET_ALL}")
            csrf_scanner = CSRFScanner(driver, config)
            csrf_results = csrf_scanner.scan_forms(forms)
            reporter.add_results('csrf', csrf_results)
        
        # Generate and display report
        print(f"\n{Fore.CYAN}📊 Generating scan report...{Style.RESET_ALL}")
        reporter.print_console_report()
        
        if args.output:
            reporter.save_report()
            print(f"{Fore.GREEN}💾 Report saved to: {args.output}{Style.RESET_ALL}")
        
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}⚠️  Scan interrupted by user{Style.RESET_ALL}")
    except Exception as e:
        print(f"{Fore.RED}❌ Error during scan: {str(e)}{Style.RESET_ALL}")
        logging.error(f"Error during scan: {str(e)}")
    finally:
        try:
            if browser_manager is not None:
                browser_manager.quit()
        except Exception as e:
            logging.error(f"Error during cleanup: {str(e)}")
            pass
    
    print(f"\n{Fore.GREEN}🔚 Scan completed{Style.RESET_ALL}")

if __name__ == "__main__":
    main()
