"""
Unit tests for AI validation components.

Tests cover:
- AIValidationDecider: AI-based validation decision making
- AITestGenerator: Test code generation
- AIResultAnalyzer: Result analysis
"""

import sys
import os

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from audit_core.models import RawFinding, CodeUnit
from llm.ai_validation_decider import AIValidationDecider
from llm.ai_test_generator import AITestGenerator
from llm.ai_result_analyzer import AIResultAnalyzer


class TestRunner:
    """Simple test runner without pytest dependency."""
    
    def __init__(self):
        self.passed = 0
        self.failed = 0
        self.errors = []
    
    def assert_true(self, condition, message=""):
        if not condition:
            raise AssertionError(message)
    
    def assert_equal(self, a, b, message=""):
        if a != b:
            raise AssertionError(f"{message} Expected {a} == {b}")
    
    def assert_in(self, item, container, message=""):
        if item not in container:
            raise AssertionError(f"{message} Expected {item} in {container}")
    
    def run_test(self, test_func, name):
        try:
            test_func()
            self.passed += 1
            print(f"  [PASS] {name}")
        except Exception as e:
            self.failed += 1
            self.errors.append((name, str(e)))
            print(f"  [FAIL] {name}: {e}")
    
    def report(self):
        print(f"\n{'='*50}")
        print(f"Tests: {self.passed + self.failed}, Passed: {self.passed}, Failed: {self.failed}")
        if self.errors:
            print("\nFailed tests:")
            for name, error in self.errors:
                print(f"  - {name}: {error}")
        print(f"{'='*50}")
        return self.failed == 0


class TestAIValidationDecider:
    """Tests for AIValidationDecider."""
    
    def __init__(self, runner):
        self.runner = runner
    
    def test_rule_based_decision_command_injection(self):
        """Test that command injection vulnerabilities are validated."""
        decider = AIValidationDecider(llm_client=None)
        
        finding = RawFinding(
            rule_id="test_rule",
            type="command_injection",
            severity="ERROR",
            confidence="high",
            file_path="test.py",
            start_line=10,
            message="Command injection vulnerability",
            engine="test_engine"
        )
        
        decision = decider.should_validate(finding)
        
        self.runner.assert_true(decision["should_validate"] is True, "Should validate command injection")
        self.runner.assert_true(decision["confidence"] >= 0.9, "Confidence should be high")
        self.runner.assert_equal(decision["strategy"], "harness", "Strategy should be harness")
        self.runner.assert_equal(decision["source"], "rules", "Source should be rules")
    
    def test_rule_based_decision_information_disclosure(self):
        """Test that information disclosure vulnerabilities are skipped."""
        decider = AIValidationDecider(llm_client=None)
        
        finding = RawFinding(
            rule_id="test_rule",
            type="information_disclosure",
            severity="INFO",
            confidence="low",
            file_path="test.py",
            start_line=5,
            message="Information disclosure",
            engine="test_engine"
        )
        
        decision = decider.should_validate(finding)
        
        self.runner.assert_true(decision["should_validate"] is False, "Should skip info disclosure")
        self.runner.assert_true(decision["confidence"] >= 0.8, "Confidence should be high")
        self.runner.assert_equal(decision["strategy"], "skip", "Strategy should be skip")
        self.runner.assert_equal(decision["source"], "rules", "Source should be rules")
    
    def test_rule_based_decision_sql_injection_high_severity(self):
        """Test that high-severity SQL injection is validated."""
        decider = AIValidationDecider(llm_client=None)
        
        finding = RawFinding(
            rule_id="test_rule",
            type="sql_injection",
            severity="ERROR",
            confidence="high",
            file_path="test.py",
            start_line=15,
            message="SQL injection vulnerability",
            engine="test_engine"
        )
        
        decision = decider.should_validate(finding)
        
        self.runner.assert_true(decision["should_validate"] is True, "Should validate SQL injection")
        self.runner.assert_equal(decision["strategy"], "direct", "Strategy should be direct")
        self.runner.assert_equal(decision["source"], "rules", "Source should be rules")
    
    def test_rule_based_decision_sql_injection_low_severity(self):
        """Test that low-severity SQL injection is skipped."""
        decider = AIValidationDecider(llm_client=None)
        
        finding = RawFinding(
            rule_id="test_rule",
            type="sql_injection",
            severity="INFO",
            confidence="low",
            file_path="test.py",
            start_line=20,
            message="Potential SQL injection",
            engine="test_engine"
        )
        
        decision = decider.should_validate(finding)
        
        self.runner.assert_true(decision["should_validate"] is False, "Should skip low severity SQL injection")
        self.runner.assert_equal(decision["strategy"], "skip", "Strategy should be skip")
        self.runner.assert_equal(decision["source"], "rules", "Source should be rules")
    
    def test_decision_includes_reason(self):
        """Test that decision includes a human-readable reason."""
        decider = AIValidationDecider(llm_client=None)
        
        finding = RawFinding(
            rule_id="test_rule",
            type="command_injection",
            severity="ERROR",
            confidence="high",
            file_path="test.py",
            start_line=10,
            message="Command injection",
            engine="test_engine"
        )
        
        decision = decider.should_validate(finding)
        
        self.runner.assert_true("reason" in decision, "Decision should include reason")
        self.runner.assert_true(isinstance(decision["reason"], str), "Reason should be string")
        self.runner.assert_true(len(decision["reason"]) > 0, "Reason should not be empty")
    
    def run_all(self):
        print("\n--- AIValidationDecider Tests ---")
        self.runner.run_test(self.test_rule_based_decision_command_injection, "Command injection validation")
        self.runner.run_test(self.test_rule_based_decision_information_disclosure, "Information disclosure skip")
        self.runner.run_test(self.test_rule_based_decision_sql_injection_high_severity, "SQL injection high severity")
        self.runner.run_test(self.test_rule_based_decision_sql_injection_low_severity, "SQL injection low severity")
        self.runner.run_test(self.test_decision_includes_reason, "Decision includes reason")


class TestAITestGenerator:
    """Tests for AITestGenerator."""
    
    def __init__(self, runner):
        self.runner = runner
    
    def test_generate_command_injection_test(self):
        """Test command injection test generation."""
        generator = AITestGenerator(llm_client=None)
        
        finding = RawFinding(
            rule_id="test_rule",
            type="command_injection",
            severity="ERROR",
            confidence="high",
            file_path="test.py",
            start_line=10,
            message="Command injection",
            engine="test_engine"
        )
        
        code_unit = CodeUnit(
            path="test.py",
            language="python",
            content="import os\nos.system(user_input)"
        )
        
        test_code = generator.generate(finding, code_unit)
        
        self.runner.assert_true(isinstance(test_code, str), "Test code should be string")
        self.runner.assert_true(len(test_code) > 0, "Test code should not be empty")
        self.runner.assert_true("os.system" in test_code or "subprocess" in test_code, "Should contain mock code")
    
    def test_generate_sql_injection_test(self):
        """Test SQL injection test generation."""
        generator = AITestGenerator(llm_client=None)
        
        finding = RawFinding(
            rule_id="test_rule",
            type="sql_injection",
            severity="ERROR",
            confidence="high",
            file_path="test.py",
            start_line=15,
            message="SQL injection",
            engine="test_engine"
        )
        
        code_unit = CodeUnit(
            path="test.py",
            language="python",
            content="query = f'SELECT * FROM users WHERE id={user_id}'"
        )
        
        test_code = generator.generate(finding, code_unit)
        
        self.runner.assert_true(isinstance(test_code, str), "Test code should be string")
        self.runner.assert_true(len(test_code) > 0, "Test code should not be empty")
        self.runner.assert_true("SQL" in test_code or "query" in test_code.lower(), "Should contain SQL related code")
    
    def test_generate_path_traversal_test(self):
        """Test path traversal test generation."""
        generator = AITestGenerator(llm_client=None)
        
        finding = RawFinding(
            rule_id="test_rule",
            type="path_traversal",
            severity="ERROR",
            confidence="high",
            file_path="test.py",
            start_line=20,
            message="Path traversal",
            engine="test_engine"
        )
        
        code_unit = CodeUnit(
            path="test.py",
            language="python",
            content="with open(user_input) as f:\n    content = f.read()"
        )
        
        test_code = generator.generate(finding, code_unit)
        
        self.runner.assert_true(isinstance(test_code, str), "Test code should be string")
        self.runner.assert_true(len(test_code) > 0, "Test code should not be empty")
        self.runner.assert_true("open(" in test_code or "path" in test_code.lower(), "Should contain file operations")
    
    def test_generate_default_test(self):
        """Test default test generation for unknown vulnerability types."""
        generator = AITestGenerator(llm_client=None)
        
        finding = RawFinding(
            rule_id="test_rule",
            type="unknown_vulnerability",
            severity="ERROR",
            confidence="high",
            file_path="test.py",
            start_line=5,
            message="Unknown vulnerability",
            engine="test_engine"
        )
        
        code_unit = CodeUnit(
            path="test.py",
            language="python",
            content="print('hello')"
        )
        
        test_code = generator.generate(finding, code_unit)
        
        self.runner.assert_true(isinstance(test_code, str), "Test code should be string")
        self.runner.assert_true(len(test_code) > 0, "Test code should not be empty")
    
    def run_all(self):
        print("\n--- AITestGenerator Tests ---")
        self.runner.run_test(self.test_generate_command_injection_test, "Command injection test")
        self.runner.run_test(self.test_generate_sql_injection_test, "SQL injection test")
        self.runner.run_test(self.test_generate_path_traversal_test, "Path traversal test")
        self.runner.run_test(self.test_generate_default_test, "Default test")


class TestAIResultAnalyzer:
    """Tests for AIResultAnalyzer."""
    
    def __init__(self, runner):
        self.runner = runner
    
    def test_analyze_command_injection_confirm(self):
        """Test analysis confirms command injection."""
        analyzer = AIResultAnalyzer(llm_client=None)
        
        finding = RawFinding(
            rule_id="test_rule",
            type="command_injection",
            severity="ERROR",
            confidence="high",
            file_path="test.py",
            start_line=10,
            message="Command injection",
            engine="test_engine"
        )
        
        execution_result = {
            "stdout": "uid=0(root) gid=0(root) groups=0(root)",
            "stderr": "",
            "exit_code": 0
        }
        
        analysis = analyzer.analyze(execution_result, finding, "")
        
        self.runner.assert_true(analysis["is_vulnerable"] is True, "Should confirm vulnerability")
        self.runner.assert_true(analysis["confidence"] >= 0.8, "Confidence should be high")
        self.runner.assert_true("evidence" in analysis, "Should include evidence")
        self.runner.assert_true("poc" in analysis, "Should include PoC")
    
    def test_analyze_command_injection_no_evidence(self):
        """Test analysis without vulnerability evidence."""
        analyzer = AIResultAnalyzer(llm_client=None)
        
        finding = RawFinding(
            rule_id="test_rule",
            type="command_injection",
            severity="ERROR",
            confidence="high",
            file_path="test.py",
            start_line=10,
            message="Command injection",
            engine="test_engine"
        )
        
        execution_result = {
            "stdout": "Hello, World!",
            "stderr": "",
            "exit_code": 0
        }
        
        analysis = analyzer.analyze(execution_result, finding, "")
        
        self.runner.assert_true("is_vulnerable" in analysis, "Should include is_vulnerable")
        self.runner.assert_true("confidence" in analysis, "Should include confidence")
        self.runner.assert_true(0.0 <= analysis["confidence"] <= 1.0, "Confidence should be in range")
    
    def test_analyze_marker_vulnerable(self):
        """Test analysis detects [VULNERABLE] marker."""
        analyzer = AIResultAnalyzer(llm_client=None)
        
        finding = RawFinding(
            rule_id="test_rule",
            type="command_injection",
            severity="ERROR",
            confidence="high",
            file_path="test.py",
            start_line=10,
            message="Command injection",
            engine="test_engine"
        )
        
        execution_result = {
            "stdout": "[VULNERABLE] Command injection detected!",
            "stderr": "",
            "exit_code": 0
        }
        
        analysis = analyzer.analyze(execution_result, finding, "")
        
        self.runner.assert_true(analysis["is_vulnerable"] is True, "Should detect vulnerability")
        self.runner.assert_true(analysis["confidence"] >= 0.85, "Confidence should be high")
    
    def test_analyze_path_traversal(self):
        """Test analysis detects path traversal."""
        analyzer = AIResultAnalyzer(llm_client=None)
        
        finding = RawFinding(
            rule_id="test_rule",
            type="path_traversal",
            severity="ERROR",
            confidence="high",
            file_path="test.py",
            start_line=20,
            message="Path traversal",
            engine="test_engine"
        )
        
        execution_result = {
            "stdout": "root:x:0:0:root:/root:/bin/bash",
            "stderr": "",
            "exit_code": 0
        }
        
        analysis = analyzer.analyze(execution_result, finding, "")
        
        self.runner.assert_true(analysis["is_vulnerable"] is True, "Should detect path traversal")
        self.runner.assert_true(analysis["confidence"] >= 0.8, "Confidence should be high")
    
    def test_analyze_empty_output(self):
        """Test analysis with empty output."""
        analyzer = AIResultAnalyzer(llm_client=None)
        
        finding = RawFinding(
            rule_id="test_rule",
            type="command_injection",
            severity="ERROR",
            confidence="high",
            file_path="test.py",
            start_line=10,
            message="Command injection",
            engine="test_engine"
        )
        
        execution_result = {
            "stdout": "",
            "stderr": "",
            "exit_code": 1
        }
        
        analysis = analyzer.analyze(execution_result, finding, "")
        
        self.runner.assert_true("is_vulnerable" in analysis, "Should include is_vulnerable")
        self.runner.assert_true(0.0 <= analysis["confidence"] <= 1.0, "Confidence should be in range")
    
    def run_all(self):
        print("\n--- AIResultAnalyzer Tests ---")
        self.runner.run_test(self.test_analyze_command_injection_confirm, "Command injection confirm")
        self.runner.run_test(self.test_analyze_command_injection_no_evidence, "No evidence")
        self.runner.run_test(self.test_analyze_marker_vulnerable, "Vulnerable marker")
        self.runner.run_test(self.test_analyze_path_traversal, "Path traversal")
        self.runner.run_test(self.test_analyze_empty_output, "Empty output")


def main():
    """Run all tests."""
    print("=" * 60)
    print("AI Validation Components Test Suite")
    print("=" * 60)
    
    runner = TestRunner()
    
    # Run all test suites
    decider_tests = TestAIValidationDecider(runner)
    decider_tests.run_all()
    
    generator_tests = TestAITestGenerator(runner)
    generator_tests.run_all()
    
    analyzer_tests = TestAIResultAnalyzer(runner)
    analyzer_tests.run_all()
    
    # Report results
    success = runner.report()
    
    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())