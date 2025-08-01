#!/usr/bin/env python3
"""
Fast runner for VS Code - optimized for speed and development
"""

import os
import sys
from pathlib import Path

def main():
    """Fast entry point optimized for VS Code"""
    
    # Ensure we're in the right directory
    project_root = Path(__file__).parent
    os.chdir(project_root)
    
    print("🚀 Fast XSS & CSRF Scanner (VS Code Optimized)")
    print("=" * 50)
    
    # Quick dependency check
    try:
        import flask
        import requests
        import bs4
        print("✅ Core dependencies available")
    except ImportError as e:
        print(f"❌ Missing dependency: {e}")
        print("Run: pip install flask requests beautifulsoup4")
        sys.exit(1)
    
    # Set environment variables for faster operation
    os.environ['FLASK_ENV'] = 'development'
    os.environ['FLASK_DEBUG'] = '1'
    
    print("\n🚀 Starting optimized web interface...")
    print("📍 URL: http://localhost:5000")
    print("⚡ Fast scanning mode enabled")
    print("🔄 Press Ctrl+C to stop")
    print("=" * 50)
    
    try:
        # Import and configure for fast operation
        from web_ui import app
        
        # Disable browser automation by default for speed
        app.config['FORCE_FAST_MODE'] = True
        
        # Run with optimized settings
        app.run(
            host='0.0.0.0', 
            port=5000, 
            debug=True,
            use_reloader=False,  # Faster startup
            threaded=True       # Better performance
        )
    except KeyboardInterrupt:
        print("\n👋 Scanner stopped")
    except Exception as e:
        print(f"❌ Error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()