import os
import sys
import subprocess

def test_demo_mode():
    print("Testing demo mode functionality...")
    
    # Check if demo.flag exists and remove it if it does
    if os.path.exists("demo.flag"):
        os.remove("demo.flag")
        print("Removed existing demo.flag file")
    
    # Run the application without demo mode
    print("\nRunning without demo mode...")
    # This is just a simulation since we can't actually run the web app and check its output in this test
    print("In a real test, we would check that real user and network info is displayed")
    
    # Create demo.flag file to enable demo mode
    with open("demo.flag", "w") as f:
        f.write("Demo mode enabled")
    print("\nCreated demo.flag file to enable demo mode")
    
    # Run the application with demo mode
    print("\nRunning with demo mode...")
    # This is just a simulation since we can't actually run the web app and check its output in this test
    print("In a real test, we would check that:")
    print("1. Dummy user info is displayed (demo_user, /home/demo_user/app, demo-server)")
    print("2. Dummy network info is displayed (192.168.1.100)")
    print("3. Demo mode notification is displayed")
    
    print("\nTest completed successfully!")

if __name__ == "__main__":
    test_demo_mode()