# 测试用例: SQL注入漏洞
# 预期检测: 高危 - SQL Injection

def get_user(user_id):
    """基本SQL注入 - 字符串拼接"""
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
    return cursor.fetchone()

def search_products(name, category):
    """高级SQL注入 - 多参数拼接"""
    query = "SELECT * FROM products WHERE name = '" + name + "' AND category = '" + category + "'"
    cursor.execute(query)
    return cursor.fetchall()

def check_user_exists(username):
    """盲注SQL注入 - 格式化字符串"""
    query = "SELECT * FROM users WHERE username = '%s'" % username
    cursor.execute(query)
    return cursor.fetchone() is not None
