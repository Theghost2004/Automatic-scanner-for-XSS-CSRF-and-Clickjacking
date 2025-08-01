#!/usr/bin/env python3
"""
VS Code compatible runner for the Advanced XSS & CSRF Vulnerability Scanner
This file makes the application easy to run in VS Code environment
"""

import os
import sys
import subprocess
from pathlib import Path

def main():
    """Main entry point for VS Code execution"""
    
    # Ensure we're in the right directory
    project_root = Path(__file__).parent
    os.chdir(project_root)
    
    print("🔧 Advanced XSS & CSRF Vulnerability Scanner")
    print("=" * 50)
    
    # Check Python version
    if sys.version_info < (3, 8):
        print("❌ Error: Python 3.8 or higher required")
        sys.exit(1)
    
    # Check if dependencies are installed
    try:
        import selenium
        import flask
        import requests
        import bs4
        print("✅ All dependencies found")
    except ImportError as e:
        print(f"❌ Missing dependency: {e}")
        print("\n📦 Installing dependencies...")
        
        # Install dependencies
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
            try:
                subprocess.check_call([sys.executable, "-m", "pip", "install", dep])
            except subprocess.CalledProcessError:
                print(f"❌ Failed to install {dep}")
                sys.exit(1)
        
        print("✅ Dependencies installed successfully")
    
    # Start the web interface
    print("\n🚀 Starting web interface...")
    print("📍 URL: http://localhost:5000")
    print("🔄 Press Ctrl+C to stop the server")
    print("=" * 50)
    
    try:
        from web_ui import app
        app.run(host='0.0.0.0', port=5000, debug=True)
    except KeyboardInterrupt:
        print("\n👋 Scanner stopped by user")
    except Exception as e:
        print(f"❌ Error starting server: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()