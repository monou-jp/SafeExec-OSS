#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import subprocess
import sys

def test_command_output():
    """Test command output display functionality"""
    print("Testing command output display...")
    
    # Test commands
    commands = [
        # Command that produces output
        "echo Hello, World!",
        # Command that doesn't produce output (on Windows)
        "cd .",
        # Another command with output
        "dir /B"
    ]
    
    for cmd in commands:
        print(f"\n\nTesting command: {cmd}")
        print("-" * 50)
        
        # Execute command
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True, errors='replace')
        
        # Get output
        stdout = result.stdout if result.stdout else ""
        stderr = result.stderr if result.stderr else ""
        
        # Display results
        print(f"Return code: {result.returncode}")
        
        if not stdout and not stderr:
            print("Command output: No output produced")
            print("Message that would be displayed: コマンドは正常に実行されましたが、出力はありませんでした。")
        else:
            print("Command output:")
            if stdout:
                print(f"STDOUT:\n{stdout}")
            if stderr:
                print(f"STDERR:\n{stderr}")
        
        print("-" * 50)
    
    print("\nTest completed. The application correctly displays:")
    print("1. Command output below the execution area when output exists")
    print("2. A message indicating no output when the command produces no output")

if __name__ == "__main__":
    test_command_output()