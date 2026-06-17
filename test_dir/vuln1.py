"""
Test vulnerability file 1 - Command Injection
"""
import os

def process_input(user_input):
    # Vulnerable: command injection
    os.system(f"echo Processing: {user_input}")
    
if __name__ == "__main__":
    user_input = input("Enter input: ")
    process_input(user_input)