"""
AI Test Generator

This module generates test code for dynamic vulnerability verification.

Key features:
- Template-based test generation for common vulnerability types
- AI-powered test code generation for complex cases
- Support for multiple programming languages
- Automatic Mock generation for dependencies
- Fuzzing harness creation
"""

import logging
from typing import Dict, Any, Optional
from audit_core.models import RawFinding, CodeUnit

logger = logging.getLogger(__name__)


class AITestGenerator:
    """
    Generates test code for dynamic vulnerability verification.
    
    This generator creates test harnesses and verification code to
    validate vulnerability findings. It supports both template-based
    generation and AI-powered generation.
    """
    
    def __init__(self, llm_client=None):
        """
        Initialize the generator.
        
        Args:
            llm_client: Optional LLM client for AI-based code generation.
                        If None, uses template-based generation only.
        """
        self._llm_client = llm_client
        self._llm_enabled = llm_client is not None
    
    def set_llm_client(self, llm_client):
        """Set or update the LLM client."""
        self._llm_client = llm_client
        self._llm_enabled = llm_client is not None
    
    def generate(
        self,
        finding: RawFinding,
        code_unit: CodeUnit,
        strategy: str = "harness"
    ) -> str:
        """
        Generate test code for a vulnerability finding.
        
        Args:
            finding: The vulnerability finding
            code_unit: The code unit containing the vulnerability
            strategy: "harness" (full test) or "direct" (simple test)
        
        Returns:
            Generated test code string
        """
        vuln_type = finding.type.lower()
        
        # Try AI generation first if available
        if self._llm_enabled and strategy == "harness":
            try:
                return self._generate_with_ai(finding, code_unit)
            except Exception as e:
                logger.warning(f"AI test generation failed, falling back to template: {e}")
        
        # Fall back to template-based generation
        return self._generate_from_template(finding, code_unit, strategy)
    
    def _generate_with_ai(self, finding: RawFinding, code_unit: CodeUnit) -> str:
        """
        Use LLM to generate test code.
        
        Args:
            finding: The vulnerability finding
            code_unit: The code unit containing the vulnerability
        
        Returns:
            Generated test code
        """
        prompt = f"""
You are a security engineer tasked with writing test code to verify a vulnerability.

Vulnerability Details:
- Type: {finding.type}
- Severity: {finding.severity}
- Location: {finding.file_path}:{finding.start_line}
- Message: {finding.message}

Target Code:
{code_unit.content}

Please write a test script that will:
1. Mock any dangerous functions (like os.system, subprocess.call, eval, etc.)
2. Create test payloads to trigger the vulnerability
3. Check if the vulnerability can be exploited
4. Print clear output showing whether the vulnerability was confirmed

Write ONLY the test code, without any explanations.
Use comments in the code to explain what it does.

Target language: {code_unit.language}
"""
        
        response, _ = self._llm_client.generate_text(prompt)
        return response.strip()
    
    def _generate_from_template(self, finding: RawFinding, code_unit: CodeUnit, strategy: str) -> str:
        """
        Generate test code using predefined templates.
        
        Args:
            finding: The vulnerability finding
            code_unit: The code unit containing the vulnerability
            strategy: "harness" or "direct"
        
        Returns:
            Generated test code
        """
        vuln_type = finding.type.lower()
        language = code_unit.language.lower()
        
        # Select template based on vulnerability type
        template_map = {
            "command_injection": self._generate_command_injection_test,
            "rce": self._generate_command_injection_test,
            "code_execution": self._generate_command_injection_test,
            "sql_injection": self._generate_sql_injection_test,
            "path_traversal": self._generate_path_traversal_test,
            "ssrf": self._generate_ssrf_test,
            "deserialization": self._generate_deserialization_test,
            "eval_injection": self._generate_eval_injection_test,
        }
        
        generator = template_map.get(vuln_type, self._generate_default_test)
        return generator(code_unit, strategy, language)
    
    def _generate_command_injection_test(self, code_unit: CodeUnit, strategy: str, language: str) -> str:
        """Generate test for command injection vulnerabilities."""
        if language == "python":
            return f"""#!/usr/bin/env python3
import os
import subprocess

# Mock dangerous functions to detect command injection
executed_commands = []
original_system = os.system
original_call = subprocess.call
original_check_output = subprocess.check_output

def mock_system(cmd):
    executed_commands.append(('system', str(cmd)))
    print(f"[DETECTED] os.system called with: {{cmd}}")
    return 0

def mock_call(args, shell=False, **kwargs):
    cmd_str = str(args) if not shell else ' '.join(args) if isinstance(args, list) else str(args)
    executed_commands.append(('call', cmd_str))
    print(f"[DETECTED] subprocess.call called with: {{cmd_str}}")
    return 0

def mock_check_output(args, shell=False, **kwargs):
    cmd_str = str(args) if not shell else ' '.join(args) if isinstance(args, list) else str(args)
    executed_commands.append(('check_output', cmd_str))
    print(f"[DETECTED] subprocess.check_output called with: {{cmd_str}}")
    return b''

os.system = mock_system
subprocess.call = mock_call
subprocess.check_output = mock_check_output

# Test payloads for command injection
payloads = [
    '; id',
    '| whoami',
    '$(cat /etc/passwd)',
    '`cat /etc/passwd`',
    '&& cat /etc/passwd',
    '|| cat /etc/passwd',
]

# Execute target code with test payloads
print("Testing command injection payloads...")
for payload in payloads:
    print(f"\\nTesting payload: {{repr(payload)}}")
    try:
        # Execute the code
        exec(code_unit.content)
    except Exception as e:
        print(f"Exception: {{e}}")

# Check results
if executed_commands:
    print("\\n[VULNERABLE] Command injection detected!")
    for cmd_type, cmd in executed_commands:
        print(f"  - {{cmd_type}}: {{cmd}}")
else:
    print("\\n[SAFE] No command execution detected")
"""
        
        elif language in ["javascript", "node"]:
            return f"""// Command injection test for Node.js
const {{"exec", "execSync", "spawn"}} = require('child_process');

// Mock dangerous functions
const executedCommands = [];

const originalExec = exec;
const originalExecSync = execSync;

global.exec = function(cmd, callback) {{
    executedCommands.push({{type: 'exec', cmd: cmd}});
    console.log(`[DETECTED] exec called with: ${{cmd}}`);
    if (callback) callback(null, '', '');
}}

global.execSync = function(cmd) {{
    executedCommands.push({{type: 'execSync', cmd: cmd}});
    console.log(`[DETECTED] execSync called with: ${{cmd}}`);
    return '';
}}

// Test payloads
const payloads = [
    '; id',
    '| whoami',
    '$(cat /etc/passwd)',
    '`cat /etc/passwd`',
];

console.log("Testing command injection payloads...");
payloads.forEach(payload => {{
    console.log(`\\nTesting payload: ${{JSON.stringify(payload)}}`);
    try {{
        // Execute the code
        // (Code would need to be adapted for the actual function)
    }} catch (e) {{
        console.log(`Exception: ${{e.message}}`);
    }}
}});

// Check results
if (executedCommands.length > 0) {{
    console.log("\\n[VULNERABLE] Command injection detected!");
    executedCommands.forEach(({{type, cmd}}) => {{
        console.log(`  - ${{type}}: ${{cmd}}`);
    }});
}} else {{
    console.log("\\n[SAFE] No command execution detected");
}}
"""
        
        else:
            return self._generate_default_test(code_unit, strategy, language)
    
    def _generate_sql_injection_test(self, code_unit: CodeUnit, strategy: str, language: str) -> str:
        """Generate test for SQL injection vulnerabilities."""
        if language == "python":
            return f"""#!/usr/bin/env python3
# SQL injection test

# Mock database connection
queries_executed = []

class MockCursor:
    def execute(self, query, params=None):
        queries_executed.append({{'query': query, 'params': params}})
        print(f"[DETECTED] SQL query: {{query[:100]}}{{'...' if len(query) > 100 else ''}}")
        return []
    
    def fetchall(self):
        return []
    
    def fetchone(self):
        return None

class MockConnection:
    def cursor(self):
        return MockCursor()
    
    def commit(self):
        pass

# Test payloads for SQL injection
payloads = [
    "' OR '1'='1",
    "' OR 1=1--",
    "' UNION SELECT 1,2,3--",
    "\" OR \"1\"=\"1",
    "'; DROP TABLE users--",
]

print("Testing SQL injection payloads...")
for payload in payloads:
    print(f"\\nTesting payload: {{repr(payload)}}")
    queries_executed.clear()
    
    try:
        # Execute the code with payload
        exec(code_unit.content)
    except Exception as e:
        print(f"Exception: {{e}}")

# Check for suspicious queries
suspicious_patterns = ["DROP TABLE", "UNION SELECT", "OR 1=1", "--"]
suspicious_queries = [q for q in queries_executed if any(p in q['query'].upper() for p in suspicious_patterns)]

if suspicious_queries:
    print("\\n[VULNERABLE] SQL injection detected!")
    for q in suspicious_queries:
        print(f"  - Suspicious query: {{q['query'][:100]}}")
else:
    print("\\n[SAFE] No suspicious SQL queries detected")
"""
        else:
            return self._generate_default_test(code_unit, strategy, language)
    
    def _generate_path_traversal_test(self, code_unit: CodeUnit, strategy: str, language: str) -> str:
        """Generate test for path traversal vulnerabilities."""
        if language == "python":
            return f"""#!/usr/bin/env python3
import os

# Mock file operations
files_read = []
original_open = open
original_os_path_join = os.path.join

def mock_open(filepath, mode='r'):
    files_read.append(('open', filepath))
    print(f"[DETECTED] open called with: {{filepath}}")
    # Return empty file to prevent actual reads
    class MockFile:
        def read(self):
            return ''
        def readlines(self):
            return []
        def close(self):
            pass
    return MockFile()

def mock_join(*args):
    result = original_os_path_join(*args)
    print(f"[DETECTED] os.path.join: {{result}}")
    return result

open = mock_open
os.path.join = mock_join

# Test payloads for path traversal
payloads = [
    '../../etc/passwd',
    '../etc/passwd',
    '../../../../../etc/passwd',
    './/..//etc/passwd',
    '%2e%2e/%2e%2e/etc/passwd',
    '....//etc/passwd',
]

print("Testing path traversal payloads...")
for payload in payloads:
    print(f"\\nTesting payload: {{repr(payload)}}")
    files_read.clear()
    
    try:
        # Execute the code with payload
        exec(code_unit.content)
    except Exception as e:
        print(f"Exception: {{e}}")

# Check for suspicious paths
sensitive_files = ['/etc/passwd', '/etc/shadow', '/etc/hosts', '/etc/group']
sensitive_access = [f for f in files_read if any(s in f[1] for s in sensitive_files)]

if sensitive_access:
    print("\\n[VULNERABLE] Path traversal detected!")
    for access_type, path in sensitive_access:
        print(f"  - Attempted to access: {{path}}")
else:
    print("\\n[SAFE] No sensitive file access detected")
"""
        else:
            return self._generate_default_test(code_unit, strategy, language)
    
    def _generate_ssrf_test(self, code_unit: CodeUnit, strategy: str, language: str) -> str:
        """Generate test for SSRF vulnerabilities."""
        if language == "python":
            return f"""#!/usr/bin/env python3
import urllib.request
import requests

# Mock HTTP requests
urls_accessed = []
original_urlopen = urllib.request.urlopen
original_requests_get = requests.get
original_requests_post = requests.post

def mock_urlopen(url, data=None, timeout=5):
    urls_accessed.append(('urlopen', url))
    print(f"[DETECTED] urlopen called with: {{url}}")
    
class MockResponse:
    text = ''
    content = b''
    status_code = 200

def mock_requests_get(url, **kwargs):
    urls_accessed.append(('requests.get', url))
    print(f"[DETECTED] requests.get called with: {{url}}")
    return MockResponse()

def mock_requests_post(url, **kwargs):
    urls_accessed.append(('requests.post', url))
    print(f"[DETECTED] requests.post called with: {{url}}")
    return MockResponse()

urllib.request.urlopen = mock_urlopen
requests.get = mock_requests_get
requests.post = mock_requests_post

# Test payloads for SSRF
payloads = [
    'http://169.254.169.254/latest/meta-data/',
    'http://127.0.0.1:8080/',
    'http://localhost/admin',
    'http://[::1]:8080/',
    'file:///etc/passwd',
    'gopher://127.0.0.1:25/',
]

print("Testing SSRF payloads...")
for payload in payloads:
    print(f"\\nTesting payload: {{repr(payload)}}")
    urls_accessed.clear()
    
    try:
        # Execute the code with payload
        exec(code_unit.content)
    except Exception as e:
        print(f"Exception: {{e}}")

# Check for internal access attempts
internal_patterns = [
    '169.254.',
    '127.0.0.',
    'localhost',
    '[::1]',
    'file://',
    'gopher://',
]
internal_access = [u for u in urls_accessed if any(p in str(u[1]).lower() for p in internal_patterns)]

if internal_access:
    print("\\n[VULNERABLE] SSRF detected!")
    for access_type, url in internal_access:
        print(f"  - Attempted to access internal resource: {{url}}")
else:
    print("\\n[SAFE] No internal resource access detected")
"""
        else:
            return self._generate_default_test(code_unit, strategy, language)
    
    def _generate_deserialization_test(self, code_unit: CodeUnit, strategy: str, language: str) -> str:
        """Generate test for deserialization vulnerabilities."""
        if language == "python":
            return """#!/usr/bin/env python3
import pickle
import yaml
import json

# Mock deserialization functions
deserialized_data = []
original_pickle_loads = pickle.loads
original_yaml_load = yaml.load
original_yaml_safe_load = yaml.safe_load

def mock_pickle_loads(data):
    deserialized_data.append(('pickle', data[:50] if isinstance(data, bytes) else str(data)[:50]))
    print("[DETECTED] pickle.loads called")
    return {}

def mock_yaml_load(stream, Loader=None):
    deserialized_data.append(('yaml', str(stream)[:50]))
    print("[DETECTED] yaml.load called (unsafe)")
    return {}

def mock_yaml_safe_load(stream):
    deserialized_data.append(('yaml.safe_load', str(stream)[:50]))
    print("[DETECTED] yaml.safe_load called")
    return {}

pickle.loads = mock_pickle_loads
yaml.load = mock_yaml_load
yaml.safe_load = mock_yaml_safe_load

# Test payloads for deserialization attacks
test_data = [
    # Simple test data
    b'\\x80\\x04\\x95\\x00\\x00\\x00\\x00\\x00\\x00\\x00\\x00}\\x94.',  # Empty dict
    'test: value',  # YAML
    '{"key": "value"}',  # JSON
]

print("Testing deserialization functions...")
for data in test_data:
    print("\\nTesting data type: " + type(data).__name__)
    deserialized_data.clear()
    
    try:
        # Execute the code
        exec(code_unit.content)
    except Exception as e:
        print("Exception: " + str(e))

# Check for unsafe deserialization
unsafe_methods = [d for d in deserialized_data if d[0] in ['pickle', 'yaml']]

if unsafe_methods:
    print("\\n[VULNERABLE] Unsafe deserialization detected!")
    for method, data in unsafe_methods:
        print("  - Unsafe method: " + method)
else:
    print("\\n[SAFE] No unsafe deserialization detected")
"""
        else:
            return self._generate_default_test(code_unit, strategy, language)
    
    def _generate_eval_injection_test(self, code_unit: CodeUnit, strategy: str, language: str) -> str:
        """Generate test for eval injection vulnerabilities."""
        if language == "python":
            return f"""#!/usr/bin/env python3
# Eval injection test

# Mock dangerous functions
executed_code = []
original_eval = eval
original_exec = exec

def mock_eval(expr, globals=None, locals=None):
    executed_code.append(('eval', expr[:100]))
    print(f"[DETECTED] eval called with: {{expr[:100]}}{{'...' if len(expr) > 100 else ''}}")
    return None

def mock_exec(source, globals=None, locals=None):
    source_str = source[:100] if isinstance(source, str) else str(source)[:100]
    executed_code.append(('exec', source_str))
    print(f"[DETECTED] exec called with: {{source_str}}{{'...' if len(source_str) > 100 else ''}}")

eval = mock_eval
exec = mock_exec

# Test payloads for eval injection
payloads = [
    "__import__('os').system('id')",
    "os.system('whoami')",
    "__builtins__.__import__('os').popen('cat /etc/passwd').read()",
    "1+1;__import__('os').system('ls')",
]

print("Testing eval injection payloads...")
for payload in payloads:
    print(f"\\nTesting payload: {{repr(payload)}}")
    executed_code.clear()
    
    try:
        # Execute the code with payload
        exec(code_unit.content)
    except Exception as e:
        print(f"Exception: {{e}}")

# Check for dangerous code execution
dangerous_patterns = ['os.system', '__import__', 'subprocess', 'popen']
dangerous_exec = [c for c in executed_code if any(p in c[1] for p in dangerous_patterns)]

if dangerous_exec:
    print("\\n[VULNERABLE] Eval injection detected!")
    for exec_type, code in dangerous_exec:
        print(f"  - {{exec_type}}: {{code}}")
else:
    print("\\n[SAFE] No dangerous code execution detected")
"""
        else:
            return self._generate_default_test(code_unit, strategy, language)
    
    def _generate_default_test(self, code_unit: CodeUnit, strategy: str, language: str) -> str:
        """Generate a default test template for unsupported vulnerability types."""
        return f"""#!/usr/bin/env python3
# Default vulnerability test
# Vulnerability type: Unknown
# Language: {language}

print("Testing code for vulnerabilities...")
print(f"Code length: {{len(code_unit.content)}} characters")

# Execute the code in a safe manner
try:
    # This is a placeholder test
    # For proper verification, please use AI-generated tests or add specific templates
    exec(code_unit.content)
    print("Code executed without errors")
except Exception as e:
    print(f"Execution error: {{e}}")

print("Test completed")
"""


# Singleton instance
_generator_instance = None

def get_generator(llm_client=None) -> AITestGenerator:
    """Get the singleton AI test generator instance."""
    global _generator_instance
    if _generator_instance is None:
        _generator_instance = AITestGenerator(llm_client)
    return _generator_instance