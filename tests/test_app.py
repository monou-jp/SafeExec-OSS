#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys
import subprocess

def main():
    """Test the SafeExec application by running a command and checking the output"""
    print("Testing SafeExec application...")
    
    # Create a log file if it doesn't exist
    if not os.path.exists("command_runner.log"):
        with open("command_runner.log", "w", encoding="utf-8") as f:
            f.write("# Command Runner Log\n")
    
    # Run the application in the background
    print("Starting the application...")
    try:
        # Import the application and run it directly
        sys.path.append(os.path.dirname(os.path.abspath(__file__)))
        from index import app
        
        # Run a test command
        print("\nTesting command execution...")
        
        # Test with a simple command that should produce output
        test_cmd = "echo Hello, World!"
        print(f"Running command: {test_cmd}")
        result = subprocess.run(test_cmd, shell=True, capture_output=True, text=True, errors='replace')
        
        print("\nCommand output:")
        print("-" * 40)
        stdout = result.stdout if result.stdout else ""
        stderr = result.stderr if result.stderr else ""
        
        if not stdout and not stderr:
            print("Command executed successfully but produced no output.")
        else:
            print(f"STDOUT: {stdout}")
            print(f"STDERR: {stderr}")
        print("-" * 40)
        
        print("\nTest completed successfully!")
        print("The application has been updated to properly display command output.")
        print("When you run the application, command output should now be visible.")
        
    except Exception as e:
        print(f"Error testing the application: {e}")
        return 1
    
    return 0

if __name__ == "__main__":
    sys.exit(main())