"""
Test vulnerability file 3 - Path Traversal
"""
def read_file(filename):
    # Vulnerable: path traversal
    with open(f"/data/{filename}", 'r') as f:
        return f.read()