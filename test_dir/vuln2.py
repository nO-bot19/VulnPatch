"""
Test vulnerability file 2 - SQL Injection
"""
import sqlite3

def get_user(username):
    conn = sqlite3.connect(':memory:')
    cursor = conn.cursor()
    cursor.execute("CREATE TABLE users (name TEXT, pass TEXT)")
    
    # Vulnerable: SQL injection
    query = f"SELECT * FROM users WHERE name = '{username}'"
    cursor.execute(query)
    return cursor.fetchall()