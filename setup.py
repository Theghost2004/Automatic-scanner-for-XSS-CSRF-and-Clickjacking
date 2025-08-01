#!/usr/bin/env python3
"""
Setup script for Advanced XSS & CSRF Vulnerability Scanner
Makes the application portable and easy to set up in any environment
"""

import os
import sys
import subprocess
from pathlib import Path

def run_command(command, description=""):
    """Run a command and handle errors"""
    try:
        print(f"Running: {description or command}")
        result = subprocess.run(command, shell=True, check=True, capture_output=True, text=True)
        if result.stdout:
            print(result.stdout)
        return True
    except subprocess.CalledProcessError as e:
        print(f"Error: {e}")
        if e.stderr:
            print(f"Error details: {e.stderr}")
        return False

def main():
    """Main setup function"""
    print("🔧 Advanced XSS & CSRF Vulnerability Scanner Setup")
    print("=" * 60)
    
    # Check Python version
    if sys.version_info < (3, 8):
        print("❌ Error: Python 3.8 or higher required")
        print(f"Current version: {sys.version}")
        return False
    
    print(f"✅ Python {sys.version.split()[0]} detected")
    
    # Create necessary directories
    directories = ['logs', 'reports', 'screenshots', 'payloads']
    for directory in directories:
        Path(directory).mkdir(exist_ok=True)
        print(f"📁 Created directory: {directory}")
    
    # Install dependencies
    print("\n📦 Installing Python dependencies...")
    dependencies = [
        "selenium>=4.15.0",
        "beautifulsoup4>=4.12.0", 
        "flask>=2.3.0",
        "requests>=2.31.0",
        "colorama>=0.4.6",
        "webdriver-manager>=4.0.0",
        "trafilatura>=1.6.4",
        "werkzeug>=2.3.0"
    ]
    
    for dep in dependencies:
        if not run_command(f'python -m pip install "{dep}"', f"Installing {dep}"):
            print(f"❌ Failed to install {dep}")
            return False
    
    print("✅ All dependencies installed successfully")
    
    # Create sample payload files
    print("\n📄 Creating sample payload files...")
    
    xss_payloads = [
        "<script>alert('XSS')</script>",
        "<img src=x onerror=alert('XSS')>",
        "<svg onload=alert('XSS')>",
        "javascript:alert('XSS')",
        "<iframe src=javascript:alert('XSS')>",
        "<body onload=alert('XSS')>",
        "<input type=text onfocus=alert('XSS') autofocus>",
        "'\"><script>alert('XSS')</script>",
        "<script>document.cookie='stolen='+document.cookie</script>"
    ]
    
    with open('payloads/sample_xss_payloads.txt', 'w') as f:
        f.write('\n'.join(xss_payloads))
    
    print("📄 Created sample_xss_payloads.txt")
    
    # Create .env file if it doesn't exist
    if not Path('.env').exists():
        print("\n⚙️ Creating .env configuration file...")
        with open('.env', 'w') as f:
            f.write("""# Environment Configuration for XSS & CSRF Scanner
FLASK_ENV=development
FLASK_DEBUG=1
DEFAULT_HEADLESS=true
DEFAULT_SCREENSHOTS=false
MAX_SCAN_TIMEOUT=300
DEFAULT_BROWSER=chrome
LOG_LEVEL=INFO
LOG_FILE=logs/scanner.log
REPORT_DIR=reports
SCREENSHOT_DIR=screenshots
SECRET_KEY=dev-secret-key-change-in-production
ALLOWED_HOSTS=localhost,127.0.0.1
""")
        print("✅ Created .env file")
    
    print("\n🎉 Setup completed successfully!")
    print("\n📋 Next steps:")
    print("1. Start the web interface: python run.py")
    print("2. Or use the CLI: python main.py --target https://example.com")
    print("3. For VS Code: Open this folder and use F5 to run")
    print("\n⚠️  Legal Notice: Only test on applications you own or have permission to test!")
    
    return True

if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)