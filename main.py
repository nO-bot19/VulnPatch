#!/usr/bin/env python3
"""
VulnPatch Security Scanner - Main Entry Point

This is the primary CLI entry point for the VulnPatch security audit platform.
It provides commands for scanning code, repositories, and generating reports.
"""

import argparse
import sys
import time
import io
from pathlib import Path

# Set UTF-8 encoding for Windows
sys.stdout = io.TextIOWrapper(sys.stdout.detach(), encoding='utf-8', errors='replace')
sys.stderr = io.TextIOWrapper(sys.stderr.detach(), encoding='utf-8', errors='replace')

# Add project root to Python path
sys.path.insert(0, str(Path(__file__).resolve().parent))

from audit_core.orchestrator import AuditOrchestrator
from audit_core.models import CodeUnit, RawFinding, AuditResult
from report import json_report, markdown_report, html_report


def setup_parser() -> argparse.ArgumentParser:
    """Setup CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="vulnpatch",
        description="VulnPatch Security Scanner - Advanced vulnerability detection platform",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter
    )
    
    subparsers = parser.add_subparsers(dest="command", help="Available commands")
    
    # Scan command
    scan_parser = subparsers.add_parser("scan", help="Scan code for vulnerabilities")
    scan_parser.add_argument(
        "--code", "-c",
        type=str,
        help="Code snippet to scan"
    )
    scan_parser.add_argument(
        "--file", "-f",
        type=str,
        help="File path to scan"
    )
    scan_parser.add_argument(
        "--dir", "-d",
        type=str,
        help="Directory path to scan recursively"
    )
    scan_parser.add_argument(
        "--github", "-g",
        type=str,
        help="GitHub repository URL to scan"
    )
    scan_parser.add_argument(
        "--language", "-l",
        type=str,
        default="auto",
        choices=["auto", "python", "javascript", "typescript", "java", "c", "cpp", "php"],
        help="Target programming language"
    )
    scan_parser.add_argument(
        "--output", "-o",
        type=str,
        default="report.json",
        help="Output file path"
    )
    scan_parser.add_argument(
        "--format", "-F",
        type=str,
        default="json",
        choices=["json", "markdown", "html"],
        help="Output format"
    )
    scan_parser.add_argument(
        "--no-llm",
        action="store_true",
        help="Disable LLM-based analysis (use rule-based only)"
    )
    
    # List commands
    list_parser = subparsers.add_parser("list", help="List available analyzers")
    
    # Version command
    version_parser = subparsers.add_parser("version", help="Show version information")
    
    return parser


def run_scan(args: argparse.Namespace) -> AuditResult:
    """Run the vulnerability scan based on arguments."""
    # Initialize orchestrator
    llm_config = None if args.no_llm else {"provider": "mock"}
    orchestrator = AuditOrchestrator(llm_config=llm_config)
    
    # Determine input type and run scan
    if args.code:
        print("Scanning code snippet...")
        return orchestrator.scan(
            input_type="code",
            code=args.code,
            language=None if args.language == "auto" else args.language
        )
    elif args.file:
        file_path = Path(args.file)
        if not file_path.exists():
            print(f"Error: File not found: {args.file}")
            sys.exit(1)
        print(f"Scanning file: {file_path}")
        return orchestrator.scan(
            input_type="path",
            repo_path=str(file_path.parent),
            language=None if args.language == "auto" else args.language
        )
    elif args.dir:
        dir_path = Path(args.dir)
        if not dir_path.is_dir():
            print(f"Error: Directory not found: {args.dir}")
            sys.exit(1)
        print(f"Scanning directory: {dir_path}")
        return orchestrator.scan(
            input_type="path",
            repo_path=str(dir_path),
            language=None if args.language == "auto" else args.language
        )
    elif args.github:
        print(f"Scanning GitHub repository: {args.github}")
        return orchestrator.scan(
            input_type="github",
            repo_url=args.github,
            language=None if args.language == "auto" else args.language
        )
    else:
        print("Error: No input specified. Use --code, --file, --dir, or --github")
        sys.exit(1)


def generate_report(result: AuditResult, output_path: str, format_type: str):
    """Generate report in the specified format."""
    output_path = Path(output_path)
    
    try:
        if format_type == "json":
            content = json_report.generate(result)
        elif format_type == "markdown":
            content = markdown_report.generate(result)
        elif format_type == "html":
            content = html_report.generate(result)
        else:
            print(f"Error: Unknown format: {format_type}")
            return
        
        output_path.write_text(content, encoding="utf-8")
        print(f"Report saved to: {output_path.resolve()}")
        
    except Exception as e:
        print(f"Error: Failed to generate report: {e}")


def print_summary(result: AuditResult):
    """Print scan summary to console."""
    summary = result.summary
    
    print("\n" + "="*60)
    print("SCAN SUMMARY")
    print("="*60)
    print(f"Total files scanned: {summary.total_code_units}")
    print(f"Total findings: {summary.total_findings}")
    print(f"Evidence bundles: {summary.total_evidence_bundles}")
    print(f"Risk score: {summary.risk_score:.2f}/100")
    print(f"Languages analyzed: {', '.join(summary.languages) if summary.languages else 'None'}")
    print("="*60)
    
    if result.findings:
        print("\nDETECTED VULNERABILITIES:")
        print("-"*60)
        for i, finding in enumerate(result.findings[:10], 1):
            severity_icon = {
                "ERROR": "[ERROR]",
                "WARN": "[WARN]",
                "INFO": "[INFO]",
                "UNKNOWN": "[UNKNOWN]"
            }.get(finding.severity, "[UNKNOWN]")
            
            print(f"{i}. {severity_icon} {finding.type}")
            print(f"   File: {finding.file_path}:{finding.start_line}")
            print(f"   Rule: {finding.rule_id}")
            print(f"   Confidence: {finding.confidence}")
            print(f"   Message: {finding.message}")
            print()
        
        if len(result.findings) > 10:
            print(f"   ... and {len(result.findings) - 10} more findings")


def list_analyzers():
    """List all registered analyzers."""
    from audit_core.registry import build_default_registry
    
    registry = build_default_registry()
    analyzers = registry.get_analyzers()
    
    print("Registered Analyzers:")
    print("-" * 60)
    
    for analyzer in analyzers:
        languages = ", ".join(analyzer.supported_languages)
        print(f"- {analyzer.name}")
        print(f"  Languages: {languages if languages else 'None'}")
        print()


def show_version():
    """Show version information."""
    print("VulnPatch Security Scanner")
    print("Version: 1.0.0")
    print("Description: Advanced vulnerability detection platform")


def main():
    """Main entry point."""
    parser = setup_parser()
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        sys.exit(0)
    
    try:
        if args.command == "scan":
            start_time = time.time()
            result = run_scan(args)
            elapsed_time = time.time() - start_time
            
            print_summary(result)
            print(f"\nScan completed in {elapsed_time:.2f} seconds")
            
            if args.output:
                generate_report(result, args.output, args.format)
                
        elif args.command == "list":
            list_analyzers()
            
        elif args.command == "version":
            show_version()
            
    except Exception as e:
        print(f"\nError: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
