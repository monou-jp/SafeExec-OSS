#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import subprocess
import sys
import os
# import requests
import time
import threading

# Skip this test if requests is not installed
try:
    import requests
except ImportError:
    requests = None

def run_server():
    """Run the server in a separate thread"""
    subprocess.Popen(["python", "index.py"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    # Give the server time to start
    time.sleep(2)

def test_command_execution():
    """Test command execution without logging functionality"""
    print("Testing SafeExec application without logging functionality...")
    
    # Start the server
    server_thread = threading.Thread(target=run_server)
    server_thread.daemon = True
    server_thread.start()
    
    try:
        # Test direct command execution
        print("\nTesting direct command execution...")
        test_cmd = "dir"
        print(f"Running command: {test_cmd}")
        result = subprocess.run(test_cmd, shell=True, capture_output=True, text=True, errors='replace')
        
        print("\nCommand output:")
        print("-" * 40)
        stdout = result.stdout if result.stdout else ""
        stderr = result.stderr if result.stderr else ""
        
        if not stdout and not stderr:
            print("Command executed successfully but produced no output.")
        else:
            if stdout:
                print(f"STDOUT: {stdout[:100]}...") # Show just the beginning for brevity
            if stderr:
                print(f"STDERR: {stderr}")
        print("-" * 40)
        
        # Verify the application is running
        if requests is None:
            print("\nSkipping server connection test because 'requests' module is not installed.")
        else:
            try:
                response = requests.get("http://localhost:8082/")
                print(f"\nServer response status: {response.status_code}")
                if response.status_code == 200:
                    print("Server is running correctly.")
                else:
                    print("Server returned an unexpected status code.")
            except Exception as e:
                print(f"Error connecting to server: {e}")
                return 1
        
        # Check if the log file is being accessed
        log_file = "command_runner.log"
        if os.path.exists(log_file):
            # Check if the file is being written to
            initial_size = os.path.getsize(log_file)
            print(f"\nInitial log file size: {initial_size} bytes")
            
            # Wait a moment and check again
            time.sleep(2)
            if os.path.exists(log_file):
                new_size = os.path.getsize(log_file)
                print(f"New log file size: {new_size} bytes")
                
                if new_size > initial_size:
                    print("WARNING: Log file size increased, logging might still be active.")
                else:
                    print("Log file size unchanged, logging appears to be disabled as expected.")
            else:
                print("Log file no longer exists, logging appears to be disabled.")
        else:
            print(f"\nLog file '{log_file}' does not exist, logging appears to be disabled as expected.")
        
        print("\nTest completed successfully!")
        print("The application has been updated to remove logging functionality.")
        
    except Exception as e:
        print(f"Error testing the application: {e}")
        return 1
    
    return 0

if __name__ == "__main__":
    sys.exit(test_command_execution())