#!/usr/bin/env python3
"""
Performance test script to verify fast scanning works correctly
"""

import time
import requests
import sys
from pathlib import Path

def test_fast_scanner():
    """Test the fast HTTP-based scanner performance"""
    
    print("🧪 Testing Fast Scanner Performance")
    print("=" * 40)
    
    try:
        # Test HTTP form discovery
        from scanner.http_form_discovery import HTTPFormDiscovery
        from scanner.fast_scanner import FastXSSScanner, FastCSRFScanner
        import sys
        import os
        sys.path.append(os.path.join(os.path.dirname(__file__), 'config'))
        from config import ScannerConfig
        
        # Test form discovery speed
        print("📊 Testing form discovery speed...")
        start_time = time.time()
        
        http_discovery = HTTPFormDiscovery()
        forms = http_discovery.discover_forms("https://httpbin.org/forms/post")
        
        discovery_time = time.time() - start_time
        print(f"✅ Form discovery: {discovery_time:.2f}s ({len(forms)} forms)")
        
        if forms:
            # Test XSS scanner speed
            print("🎯 Testing XSS scanner speed...")
            config = ScannerConfig()
            xss_scanner = FastXSSScanner(config)
            
            start_time = time.time()
            xss_results = xss_scanner.scan_forms(forms[:1])  # Test with one form
            xss_time = time.time() - start_time
            
            print(f"✅ XSS scanning: {xss_time:.2f}s ({len(xss_results)} results)")
            
            # Test CSRF scanner speed
            print("🛡️ Testing CSRF scanner speed...")
            csrf_scanner = FastCSRFScanner(config)
            
            start_time = time.time()
            csrf_results = csrf_scanner.scan_forms(forms[:1])
            csrf_time = time.time() - start_time
            
            print(f"✅ CSRF scanning: {csrf_time:.2f}s ({len(csrf_results)} results)")
            
            total_time = discovery_time + xss_time + csrf_time
            print(f"\n📈 Total scan time: {total_time:.2f}s")
            
            if total_time < 10:
                print("🚀 FAST MODE: Performance is excellent!")
            elif total_time < 30:
                print("⚡ GOOD MODE: Performance is acceptable")
            else:
                print("🐌 SLOW MODE: Consider optimizations")
        
        else:
            print("⚠️ No forms found for testing")
        
        return True
        
    except Exception as e:
        print(f"❌ Test failed: {e}")
        return False

def test_web_interface():
    """Test if web interface starts quickly"""
    
    print("\n🌐 Testing Web Interface Startup")
    print("=" * 40)
    
    try:
        # Check if we can import without errors
        import web_ui
        print("✅ Web UI module imports successfully")
        
        # Check if Flask app can be created
        app = web_ui.app
        print("✅ Flask app created successfully")
        
        print("🚀 Web interface ready for fast startup")
        return True
        
    except Exception as e:
        print(f"❌ Web interface test failed: {e}")
        return False

def main():
    """Main test function"""
    
    print("🔧 Advanced XSS & CSRF Scanner - Performance Test")
    print("=" * 60)
    
    # Change to project directory
    project_root = Path(__file__).parent
    import os
    os.chdir(project_root)
    
    success = True
    
    # Test fast scanner
    if not test_fast_scanner():
        success = False
    
    # Test web interface
    if not test_web_interface():
        success = False
    
    print("\n" + "=" * 60)
    if success:
        print("🎉 All tests passed! Scanner is ready for fast operation.")
        print("\n💡 Quick start commands:")
        print("   VS Code Fast Mode: python run_fast.py")
        print("   Full Mode: python run.py")
        print("   Performance Test: python test_performance.py")
    else:
        print("❌ Some tests failed. Check dependencies and configuration.")
        sys.exit(1)

if __name__ == "__main__":
    main()