"""
Setup Verification Script
Checks that all required files and dependencies are present
"""

import os
import sys

def check_python_version():
    """Check Python version"""
    version = sys.version_info
    print(f"✓ Python version: {version.major}.{version.minor}.{version.micro}")
    if version.major < 3 or (version.major == 3 and version.minor < 7):
        print("  ⚠️  Warning: Python 3.7+ recommended")
        return False
    return True

def check_dependencies():
    """Check required packages"""
    required_packages = {
        'numpy': 'numpy',
        'sklearn': 'scikit-learn'
    }
    
    missing = []
    for import_name, package_name in required_packages.items():
        try:
            __import__(import_name)
            print(f"✓ {package_name} installed")
        except ImportError:
            print(f"✗ {package_name} NOT installed")
            missing.append(package_name)
    
    return missing

def check_files():
    """Check required project files"""
    required_files = [
        'threat_detection_db.py',
        'ml_threat_models.py',
        'detection_engine.py',
        'demo_system.py'
    ]
    
    missing = []
    for filename in required_files:
        if os.path.exists(filename):
            print(f"✓ {filename} found")
        else:
            print(f"✗ {filename} NOT found")
            missing.append(filename)
    
    return missing

def main():
    print("="*60)
    print("AI THREAT DETECTION SYSTEM - SETUP VERIFICATION")
    print("="*60)
    
    print("\n1. Checking Python version...")
    python_ok = check_python_version()
    
    print("\n2. Checking required packages...")
    missing_packages = check_dependencies()
    
    print("\n3. Checking project files...")
    missing_files = check_files()
    
    print("\n" + "="*60)
    print("VERIFICATION RESULTS")
    print("="*60)
    
    if python_ok and not missing_packages and not missing_files:
        print("\n✅ All checks passed! You're ready to run the system.")
        print("\nTo start the demo, run:")
        print("  python demo_system.py")
    else:
        print("\n❌ Setup incomplete. Please fix the following:\n")
        
        if missing_packages:
            print("Missing packages:")
            for pkg in missing_packages:
                print(f"  - {pkg}")
            print("\nInstall with:")
            print(f"  pip install {' '.join(missing_packages)}")
        
        if missing_files:
            print("\nMissing files:")
            for file in missing_files:
                print(f"  - {file}")
            print("\nMake sure all files are in the current directory:")
            print(f"  {os.getcwd()}")
    
    print("\n" + "="*60)

if __name__ == "__main__":
    main()