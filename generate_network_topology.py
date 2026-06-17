#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
网络拓扑图生成器 - SVG版本
生成美观的系统部署架构图 - 矩形节点版本
"""

def generate_topology():
    colors = {
        'frontend': '#4285F4',
        'backend': '#EA4335',
        'database': '#34A853',
        'redis': '#FBBC05',
        'sandbox': '#9C27B0',
        'loadbalancer': '#FF6F00',
        'user': '#00BCD4',
        'api': '#673AB7',
    }
    
    # 定义节点 - 使用矩形，文字在上方
    nodes = [
        {'id': 'user', 'label': '用户', 'x': 400, 'y': 80, 'color': colors['user'], 'type': 'user'},
        {'id': 'lb', 'label': 'Nginx\n负载均衡', 'x': 400, 'y': 170, 'color': colors['loadbalancer'], 'type': 'loadbalancer'},
        {'id': 'frontend', 'label': 'Vue.js\n前端', 'x': 400, 'y': 260, 'color': colors['frontend'], 'type': 'frontend'},
        {'id': 'api', 'label': 'API\nGateway', 'x': 400, 'y': 350, 'color': colors['api'], 'type': 'api'},
        {'id': 'scan', 'label': '扫描\n服务', 'x': 200, 'y': 470, 'color': colors['backend'], 'type': 'backend'},
        {'id': 'analysis', 'label': '分析\n服务', 'x': 400, 'y': 470, 'color': colors['backend'], 'type': 'backend'},
        {'id': 'report', 'label': '报告\n服务', 'x': 600, 'y': 470, 'color': colors['backend'], 'type': 'backend'},
        {'id': 'postgres', 'label': 'PostgreSQL', 'x': 200, 'y': 590, 'color': colors['database'], 'type': 'database'},
        {'id': 'redis', 'label': 'Redis\n缓存', 'x': 400, 'y': 590, 'color': colors['redis'], 'type': 'redis'},
        {'id': 'sandbox', 'label': 'Docker\n沙箱', 'x': 600, 'y': 590, 'color': colors['sandbox'], 'type': 'sandbox'},
    ]
    
    edges = [
        ('user', 'lb'),
        ('lb', 'frontend'),
        ('frontend', 'api'),
        ('api', 'scan'),
        ('api', 'analysis'),
        ('api', 'report'),
        ('scan', 'postgres'),
        ('scan', 'redis'),
        ('scan', 'sandbox'),
        ('analysis', 'postgres'),
        ('analysis', 'redis'),
        ('report', 'postgres'),
        ('report', 'redis'),
    ]
    
    layers = [
        {'name': '用户层', 'y': 80},
        {'name': '接入层', 'y': 170},
        {'name': '前端层', 'y': 260},
        {'name': 'API网关', 'y': 350},
        {'name': '后端服务层', 'y': 470},
        {'name': '数据/沙箱层', 'y': 590},
    ]
    
    svg_content = f'''<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="800" height="700" viewBox="0 0 800 700">
    <defs>
        <clipPath id="mainClip">
            <rect x="0" y="0" width="800" height="700" rx="10"/>
        </clipPath>
        
        <linearGradient id="gradFrontend" x1="0%" y1="0%" x2="0%" y2="100%">
            <stop offset="0%" style="stop-color:{colors['frontend']};stop-opacity:1" />
            <stop offset="100%" style="stop-color:{adjust_color(colors['frontend'], -30)};stop-opacity:1" />
        </linearGradient>
        <linearGradient id="gradBackend" x1="0%" y1="0%" x2="0%" y2="100%">
            <stop offset="0%" style="stop-color:{colors['backend']};stop-opacity:1" />
            <stop offset="100%" style="stop-color:{adjust_color(colors['backend'], -30)};stop-opacity:1" />
        </linearGradient>
        <linearGradient id="gradDatabase" x1="0%" y1="0%" x2="0%" y2="100%">
            <stop offset="0%" style="stop-color:{colors['database']};stop-opacity:1" />
            <stop offset="100%" style="stop-color:{adjust_color(colors['database'], -30)};stop-opacity:1" />
        </linearGradient>
        <linearGradient id="gradRedis" x1="0%" y1="0%" x2="0%" y2="100%">
            <stop offset="0%" style="stop-color:{colors['redis']};stop-opacity:1" />
            <stop offset="100%" style="stop-color:{adjust_color(colors['redis'], -30)};stop-opacity:1" />
        </linearGradient>
        <linearGradient id="gradSandbox" x1="0%" y1="0%" x2="0%" y2="100%">
            <stop offset="0%" style="stop-color:{colors['sandbox']};stop-opacity:1" />
            <stop offset="100%" style="stop-color:{adjust_color(colors['sandbox'], -30)};stop-opacity:1" />
        </linearGradient>
        <linearGradient id="gradLB" x1="0%" y1="0%" x2="0%" y2="100%">
            <stop offset="0%" style="stop-color:{colors['loadbalancer']};stop-opacity:1" />
            <stop offset="100%" style="stop-color:{adjust_color(colors['loadbalancer'], -30)};stop-opacity:1" />
        </linearGradient>
        <linearGradient id="gradUser" x1="0%" y1="0%" x2="0%" y2="100%">
            <stop offset="0%" style="stop-color:{colors['user']};stop-opacity:1" />
            <stop offset="100%" style="stop-color:{adjust_color(colors['user'], -30)};stop-opacity:1" />
        </linearGradient>
        <linearGradient id="gradAPI" x1="0%" y1="0%" x2="0%" y2="100%">
            <stop offset="0%" style="stop-color:{colors['api']};stop-opacity:1" />
            <stop offset="100%" style="stop-color:{adjust_color(colors['api'], -30)};stop-opacity:1" />
        </linearGradient>
        
        <filter id="shadow" x="-10%" y="-10%" width="120%" height="120%">
            <feDropShadow dx="2" dy="2" stdDeviation="3" flood-opacity="0.2"/>
        </filter>
    </defs>
    
    <g clip-path="url(#mainClip)">
        <!-- 背景 -->
        <rect width="800" height="700" fill="#f8f9fa" rx="10"/>
        
        <!-- 标题 -->
        <text x="400" y="35" font-family="Microsoft YaHei, sans-serif" font-size="24" font-weight="bold" fill="#333" text-anchor="middle">
            系统部署架构图
        </text>
        <text x="400" y="55" font-family="Microsoft YaHei, sans-serif" font-size="12" fill="#666" text-anchor="middle">
            第十九届全国大学生信息安全竞赛作品赛
        </text>
        
        <!-- 层背景 -->
        {''.join([f'''<rect x="100" y="{layer['y'] - 45}" width="600" height="90" fill="white" opacity="0.7" rx="8" stroke="#ddd" stroke-width="1"/>''' for layer in layers])}
        
        <!-- 层标签 -->
        {''.join([f'''<text x="70" y="{layer['y'] + 5}" font-family="Microsoft YaHei, sans-serif" font-size="13" font-weight="bold" fill="#555" text-anchor="end">
            {layer['name']}
        </text>''' for layer in layers])}
        
        <!-- 连接线 -->
        {''.join([generate_edge(nodes, edge[0], edge[1]) for edge in edges])}
        
        <!-- 节点 -->
        {''.join([generate_node(node) for node in nodes])}
        
        <!-- 图例 -->
        <rect x="650" y="610" width="130" height="80" fill="white" rx="5" stroke="#ddd" stroke-width="1"/>
        <text x="715" y="630" font-family="Microsoft YaHei, sans-serif" font-size="12" font-weight="bold" fill="#333" text-anchor="middle">图例</text>
        
        <rect x="662" y="642" width="16" height="16" fill="url(#gradFrontend)" rx="3"/>
        <text x="690" y="654" font-family="Microsoft YaHei, sans-serif" font-size="10" fill="#333">前端</text>
        
        <rect x="662" y="662" width="16" height="16" fill="url(#gradBackend)" rx="3"/>
        <text x="690" y="674" font-family="Microsoft YaHei, sans-serif" font-size="10" fill="#333">后端服务</text>
        
        <rect x="717" y="642" width="16" height="16" fill="url(#gradDatabase)" rx="3"/>
        <text x="745" y="654" font-family="Microsoft YaHei, sans-serif" font-size="10" fill="#333">数据库</text>
        
        <rect x="717" y="662" width="16" height="16" fill="url(#gradRedis)" rx="3"/>
        <text x="745" y="674" font-family="Microsoft YaHei, sans-serif" font-size="10" fill="#333">缓存</text>
        
        <rect x="662" y="682" width="16" height="16" fill="url(#gradSandbox)" rx="3"/>
        <text x="690" y="694" font-family="Microsoft YaHei, sans-serif" font-size="10" fill="#333">沙箱</text>
        
        <rect x="717" y="682" width="16" height="16" fill="url(#gradLB)" rx="3"/>
        <text x="745" y="694" font-family="Microsoft YaHei, sans-serif" font-size="10" fill="#333">负载均衡</text>
    </g>
</svg>'''
    
    svg_path = 'test_results/network_topology.svg'
    with open(svg_path, 'w', encoding='utf-8') as f:
        f.write(svg_content)
    
    print(f"SVG topology generated: {svg_path}")
    
    html_content = '''<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <title>系统部署架构图</title>
    <style>
        body { 
            font-family: 'Microsoft YaHei', sans-serif; 
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            min-height: 100vh;
            display: flex;
            justify-content: center;
            align-items: center;
            padding: 20px;
            margin: 0;
        }
        .container {
            background: white;
            border-radius: 16px;
            box-shadow: 0 20px 60px rgba(0,0,0,0.3);
            padding: 20px;
        }
        svg {
            max-width: 100%;
            height: auto;
            border-radius: 8px;
        }
        .title {
            text-align: center;
            font-size: 24px;
            font-weight: bold;
            color: #333;
            margin-bottom: 10px;
        }
        .subtitle {
            text-align: center;
            font-size: 14px;
            color: #666;
            margin-bottom: 20px;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="title">系统部署架构图</div>
        <div class="subtitle">第十九届全国大学生信息安全竞赛作品赛</div>
        <embed src="network_topology.svg" type="image/svg+xml" width="800" height="700"/>
    </div>
</body>
</html>'''
    
    html_path = 'test_results/network_topology.html'
    with open(html_path, 'w', encoding='utf-8') as f:
        f.write(html_content)
    
    print(f"HTML preview generated: {html_path}")
    
    return svg_path, html_path

def adjust_color(hex_color, amount):
    hex_color = hex_color.lstrip('#')
    r = max(0, min(255, int(hex_color[0:2], 16) + amount))
    g = max(0, min(255, int(hex_color[2:4], 16) + amount))
    b = max(0, min(255, int(hex_color[4:6], 16) + amount))
    return f'#{r:02x}{g:02x}{b:02x}'

def generate_edge(nodes, from_id, to_id):
    from_node = next(n for n in nodes if n['id'] == from_id)
    to_node = next(n for n in nodes if n['id'] == to_id)
    
    # 从矩形底部到矩形顶部
    x1, y1 = from_node['x'], from_node['y'] + 25  # 矩形底部
    x2, y2 = to_node['x'], to_node['y'] - 35      # 矩形顶部（文字下方）
    
    dx = x2 - x1
    dy = y2 - y1
    length = (dx**2 + dy**2)**0.5
    nx = dx / length
    ny = dy / length
    
    arrow_x = x2 - nx * 8
    arrow_y = y2 - ny * 8
    
    angle = 25
    arrow_len = 10
    
    return f'''
    <!-- 连接线 {from_id} -> {to_id} -->
    <line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="#555" stroke-width="2" stroke-dasharray="4,2"/>
    <!-- 箭头 -->
    <polygon 
        points="{arrow_x},{arrow_y} {arrow_x - arrow_len*cos(angle)*nx - arrow_len*sin(angle)*ny},{arrow_y - arrow_len*cos(angle)*ny + arrow_len*sin(angle)*nx} {arrow_x - arrow_len*cos(angle)*nx + arrow_len*sin(angle)*ny},{arrow_y - arrow_len*cos(angle)*ny - arrow_len*sin(angle)*nx}" 
        fill="#555"
    />'''

def generate_node(node):
    x, y = node['x'], node['y']
    color_map = {
        'user': 'gradUser',
        'loadbalancer': 'gradLB',
        'frontend': 'gradFrontend',
        'api': 'gradAPI',
        'backend': 'gradBackend',
        'database': 'gradDatabase',
        'redis': 'gradRedis',
        'sandbox': 'gradSandbox',
    }
    
    # 矩形宽度根据文字长度调整
    label_lines = node['label'].split('\n')
    box_width = max(80, len(label_lines[0]) * 12 + 20)
    box_height = 30
    
    # 文字在矩形上方
    text_y = y - 15  # 文字在矩形上方15像素
    
    return f'''
    <!-- 节点 {node['id']} -->
    <!-- 文字（在矩形上方） -->
    <text x="{x}" y="{text_y}" font-family="Microsoft YaHei, sans-serif" font-size="12" font-weight="bold" fill="#333" text-anchor="middle">
        <tspan x="{x}" dy="0">{label_lines[0]}</tspan>
        {f'<tspan x="{x}" dy="16">{label_lines[1]}</tspan>' if len(label_lines) > 1 else ''}
    </text>
    <!-- 矩形 -->
    <rect x="{x - box_width/2}" y="{y}" width="{box_width}" height="{box_height}" fill="url(#{color_map[node['type']]})" filter="url(#shadow)" stroke="white" stroke-width="2" rx="5"/>'''

def cos(deg):
    import math
    return math.cos(math.radians(deg))

def sin(deg):
    import math
    return math.sin(math.radians(deg))

if __name__ == '__main__':
    generate_topology()