"""
Docker Sandbox Module

Provides isolated execution environment for dynamic code verification.
This module is designed to safely execute potentially malicious code
in a Docker container to verify vulnerability findings.

Key features:
- Isolated container execution
- Resource limits (CPU, memory)
- Network restrictions
- File system isolation
- Execution time limits
- Container reuse for batch verification
"""

import os
import subprocess
import tempfile
import uuid
import shutil
from typing import Dict, Any, Optional, Tuple
from pathlib import Path


class DockerSandbox:
    """
    Docker-based sandbox for secure code execution.
    
    Provides isolation for dynamic verification of vulnerabilities.
    Supports container reuse for batch verification to improve performance.
    """
    
    def __init__(self):
        self._docker_available = self._check_docker_available()
        self._container_prefix = "vulnpatch-sandbox-"
        # Container reuse state
        self._container_id = None
        self._container_running = False
        self._shared_temp_dir = None
        self._current_language = None
    
    def _check_docker_available(self) -> bool:
        """Check if Docker is available on the system."""
        try:
            result = subprocess.run(
                ["docker", "--version"],
                capture_output=True,
                text=True,
                timeout=10
            )
            return result.returncode == 0
        except (subprocess.CalledProcessError, FileNotFoundError, TimeoutError):
            return False
    
    def is_available(self) -> bool:
        """Check if Docker sandbox is available."""
        return self._docker_available
    
    def start_container(
        self,
        language: str = "python",
        memory_limit: str = "1g",
        cpu_limit: str = "2.0"
    ) -> bool:
        """
        Start a long-running container for batch verification.
        
        Args:
            language: Programming language to use
            memory_limit: Memory limit (e.g., "256m", "1g")
            cpu_limit: CPU limit as a fraction (e.g., "0.5" for half a core)
        
        Returns:
            True if container started successfully
        """
        if not self._docker_available:
            return False
        
        if self._container_running:
            return True
        
        try:
            # Create shared temp directory
            self._shared_temp_dir = tempfile.mkdtemp(prefix="vulnpatch-shared-")
            self._container_id = self._container_prefix + str(uuid.uuid4())[:8]
            self._current_language = language
            
            image_name = self._get_image_name(language)
            
            cmd = [
                "docker", "run",
                "-d",  # Run in background
                "--rm",
                "--name", self._container_id,
                "--memory", memory_limit,
                "--cpus", cpu_limit,
                "--network", "none",
                "--read-only",
                "--tmpfs", "/tmp",
                "-v", f"{self._shared_temp_dir}:/code",
                "-w", "/code",
                image_name,
                "sleep", "3600"  # Keep container running for 1 hour
            ]
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            
            if result.returncode == 0:
                self._container_running = True
                return True
            else:
                self._cleanup_temp_dir()
                return False
                
        except Exception:
            self._cleanup_temp_dir()
            return False
    
    def execute_in_container(
        self,
        code: str,
        language: str = "python",
        timeout: int = 30
    ) -> Dict[str, Any]:
        """
        Execute code in an already running container.
        
        Args:
            code: The code to execute
            language: Programming language
            timeout: Maximum execution time in seconds
        
        Returns:
            Dictionary containing execution results
        """
        if not self._container_running:
            return {
                "success": False,
                "error": "Container not running. Call start_container() first.",
                "stdout": "",
                "stderr": "",
                "exit_code": None,
                "execution_time": 0
            }
        
        try:
            # Write code to shared directory
            code_file = self._write_code_file(code, language, self._shared_temp_dir)
            
            # Build execute command
            run_cmd = self._get_run_command(language)
            
            # Use docker exec to run in existing container
            cmd = ["docker", "exec", self._container_id]
            cmd.extend(run_cmd)
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout + 5
            )
            
            return {
                "success": True,
                "error": "",
                "stdout": result.stdout,
                "stderr": result.stderr,
                "exit_code": result.returncode,
                "execution_time": result.returncode
            }
            
        except subprocess.TimeoutExpired:
            return {
                "success": False,
                "error": "Execution timed out",
                "stdout": "",
                "stderr": "",
                "exit_code": None,
                "execution_time": timeout
            }
        except Exception as e:
            return {
                "success": False,
                "error": str(e),
                "stdout": "",
                "stderr": "",
                "exit_code": None,
                "execution_time": 0
            }
    
    def stop_container(self):
        """Stop and clean up the running container."""
        if self._container_running:
            try:
                subprocess.run(
                    ["docker", "stop", self._container_id],
                    capture_output=True,
                    timeout=10
                )
            except Exception:
                pass
            
            self._container_running = False
            self._container_id = None
            self._current_language = None
        
        self._cleanup_temp_dir()
    
    def _cleanup_temp_dir(self):
        """Clean up shared temp directory."""
        if self._shared_temp_dir and os.path.exists(self._shared_temp_dir):
            try:
                shutil.rmtree(self._shared_temp_dir)
            except Exception:
                pass
            self._shared_temp_dir = None
    
    def execute_code(
        self,
        code: str,
        language: str = "python",
        timeout: int = 30,
        memory_limit: str = "256m",
        cpu_limit: str = "0.5"
    ) -> Dict[str, Any]:
        """
        Execute code in a new Docker container (single execution mode).
        
        Args:
            code: The code to execute
            language: Programming language (python, javascript, etc.)
            timeout: Maximum execution time in seconds
            memory_limit: Memory limit (e.g., "256m", "1g")
            cpu_limit: CPU limit as a fraction (e.g., "0.5" for half a core)
        
        Returns:
            Dictionary containing execution results
        """
        if not self._docker_available:
            return {
                "success": False,
                "error": "Docker is not available",
                "stdout": "",
                "stderr": "",
                "exit_code": None,
                "execution_time": 0
            }
        
        container_id = self._container_prefix + str(uuid.uuid4())[:8]
        
        try:
            # Create temp directory for code
            with tempfile.TemporaryDirectory() as temp_dir:
                # Write code to file
                code_file = self._write_code_file(code, language, temp_dir)
                
                # Build docker run command
                cmd = self._build_docker_command(
                    code_file,
                    language,
                    container_id,
                    timeout,
                    memory_limit,
                    cpu_limit
                )
                
                # Execute
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=timeout + 5
                )
                
                return {
                    "success": True,
                    "error": "",
                    "stdout": result.stdout,
                    "stderr": result.stderr,
                    "exit_code": result.returncode,
                    "execution_time": result.returncode
                }
                
        except subprocess.TimeoutExpired:
            return {
                "success": False,
                "error": "Execution timed out",
                "stdout": "",
                "stderr": "",
                "exit_code": None,
                "execution_time": timeout
            }
        except Exception as e:
            return {
                "success": False,
                "error": str(e),
                "stdout": "",
                "stderr": "",
                "exit_code": None,
                "execution_time": 0
            }
        finally:
            # Clean up container if it exists
            self._cleanup_container(container_id)
    
    def _write_code_file(self, code: str, language: str, temp_dir: str) -> str:
        """Write code to a temporary file based on language."""
        extensions = {
            "python": ".py",
            "javascript": ".js",
            "java": ".java",
            "cpp": ".cpp",
            "c": ".c"
        }
        
        ext = extensions.get(language.lower(), ".txt")
        file_path = os.path.join(temp_dir, f"code{ext}")
        
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(code)
        
        return file_path
    
    def _build_docker_command(
        self,
        code_file: str,
        language: str,
        container_id: str,
        timeout: int,
        memory_limit: str,
        cpu_limit: str
    ) -> list:
        """Build the Docker run command."""
        image_name = self._get_image_name(language)
        code_dir = os.path.dirname(code_file)
        
        # Base command
        cmd = [
            "docker", "run",
            "--rm",
            "--name", container_id,
            "--memory", memory_limit,
            "--cpus", cpu_limit,
            "--network", "none",  # No network access
            "--read-only",  # Read-only filesystem
            "--tmpfs", "/tmp",  # Allow temp files
            "-v", f"{code_dir}:/code",
            "-w", "/code"
        ]
        
        # Add language-specific command
        run_cmd = self._get_run_command(language)
        cmd.extend(image_name.split())
        cmd.extend(run_cmd)
        
        return cmd
    
    def _get_image_name(self, language: str) -> str:
        """Get the appropriate Docker image for the language."""
        images = {
            "python": "python:3.11-slim",
            "javascript": "node:20-slim",
            "java": "openjdk:21-slim",
            "cpp": "gcc:12-slim",
            "c": "gcc:12-slim"
        }
        return images.get(language.lower(), "python:3.11-slim")
    
    def _get_run_command(self, language: str) -> list:
        """Get the command to run for the language."""
        commands = {
            "python": ["python", "/code/code.py"],
            "javascript": ["node", "/code/code.js"],
            "java": ["bash", "-c", "javac /code/code.java && java -cp /code code"],
            "cpp": ["bash", "-c", "g++ /code/code.cpp -o /tmp/a.out && /tmp/a.out"],
            "c": ["bash", "-c", "gcc /code/code.c -o /tmp/a.out && /tmp/a.out"]
        }
        return commands.get(language.lower(), ["python", "/code/code.py"])
    
    def _cleanup_container(self, container_id: str):
        """Clean up any remaining container."""
        try:
            subprocess.run(
                ["docker", "rm", "-f", container_id],
                capture_output=True,
                timeout=5
            )
        except Exception:
            pass
    
    def verify_vulnerability(
        self,
        code: str,
        language: str,
        vulnerability_type: str,
        expected_behavior: str = "exploit"
    ) -> Dict[str, Any]:
        """
        Verify a vulnerability by executing the code.
        
        Args:
            code: The code to test
            language: Programming language
            vulnerability_type: Type of vulnerability to verify
            expected_behavior: Expected outcome ("exploit", "crash", "access")
        
        Returns:
            Verification result with confidence level
        """
        result = self.execute_code(code, language)
        
        if not result["success"]:
            return {
                "verified": False,
                "confidence": 0.0,
                "message": f"Execution failed: {result['error']}",
                "details": result
            }
        
        # Analyze results based on vulnerability type
        analysis = self._analyze_execution(result, vulnerability_type, expected_behavior)
        
        return {
            "verified": analysis["verified"],
            "confidence": analysis["confidence"],
            "message": analysis["message"],
            "details": result
        }
    
    def _analyze_execution(
        self,
        result: Dict[str, Any],
        vulnerability_type: str,
        expected_behavior: str
    ) -> Dict[str, Any]:
        """Analyze execution results to determine if vulnerability is verified."""
        stdout = result.get("stdout", "")
        stderr = result.get("stderr", "")
        exit_code = result.get("exit_code", 0)
        
        # Command Injection detection
        if vulnerability_type.lower() in ["command injection", "rce"]:
            if "root" in stdout.lower() or "etc" in stdout.lower():
                return {
                    "verified": True,
                    "confidence": 0.95,
                    "message": "Command injection verified - unexpected system access detected"
                }
        
        # Path Traversal detection
        if vulnerability_type.lower() in ["path traversal", "directory traversal"]:
            if "etc/passwd" in stdout.lower() or "root:" in stdout.lower():
                return {
                    "verified": True,
                    "confidence": 0.95,
                    "message": "Path traversal verified - sensitive file access detected"
                }
        
        # SQL Injection detection
        if vulnerability_type.lower() in ["sql injection"]:
            if "error" in stderr.lower() or "syntax" in stderr.lower():
                return {
                    "verified": True,
                    "confidence": 0.7,
                    "message": "SQL injection likely - database error detected"
                }
        
        # General check for unexpected behavior
        if exit_code != 0:
            return {
                "verified": True,
                "confidence": 0.5,
                "message": f"Abnormal exit code ({exit_code}) indicates potential vulnerability"
            }
        
        return {
            "verified": False,
            "confidence": 0.3,
            "message": "No definitive vulnerability behavior detected"
        }
    
    def __del__(self):
        """Cleanup on destruction."""
        self.stop_container()


# Singleton instance
_sandbox_instance = None

def get_sandbox() -> DockerSandbox:
    """Get the singleton Docker sandbox instance."""
    global _sandbox_instance
    if _sandbox_instance is None:
        _sandbox_instance = DockerSandbox()
    return _sandbox_instance