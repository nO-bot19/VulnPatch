# 测试用例: 路径遍历漏洞
# 预期检测: 中危 - Path Traversal

def read_user_file(filename):
    """路径遍历 - 直接拼接路径"""
    with open("/data/files/" + filename, 'r') as f:
        return f.read()

def get_report(report_name):
    """路径遍历 - os.path.join"""
    base_path = "/var/reports"
    file_path = os.path.join(base_path, report_name)
    return open(file_path).read()
