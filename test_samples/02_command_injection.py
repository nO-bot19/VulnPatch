# 测试用例: 命令注入漏洞
# 预期检测: 高危 - Command Injection

import os
import subprocess

def ping_host(hostname):
    """OS命令注入 - os.system"""
    os.system("ping -c 4 " + hostname)

def run_command(user_input):
    """Subprocess命令注入 - shell=True"""
    subprocess.call(user_input, shell=True)

def calculate(expression):
    """Eval代码注入"""
    result = eval(expression)
    return result
