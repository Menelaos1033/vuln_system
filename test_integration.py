#!/usr/bin/env python3
"""
漏洞管理系统集成测试脚本
测试所有新功能是否正常工作
"""

import sqlite3
import json
import os
import sys
from datetime import datetime

# 添加当前目录到Python路径
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

def test_database_schema():
    """测试数据库架构"""
    print("=== 测试数据库架构 ===")
    
    base_dir = os.path.dirname(os.path.abspath(__file__))
    db_path = os.path.join(base_dir, 'database.db')
    
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    # 检查所有表是否存在
    tables = ['vuln', 'vuln_aggregate', 'vuln_fix', 'scan_history', 'kg_nodes', 'kg_edges', 'vuln_knowledge_base']
    
    for table in tables:
        cursor.execute(f"SELECT name FROM sqlite_master WHERE type='table' AND name='{table}'")
        result = cursor.fetchone()
        if result:
            print(f"✓ 表 {table} 存在")
        else:
            print(f"✗ 表 {table} 不存在")
    
    conn.close()

def test_vulnerability_manager():
    """测试漏洞管理器"""
    print("\n=== 测试漏洞管理器 ===")
    
    try:
        from vulnerability_manager import vulnerability_aggregator, report_generator, scanner_manager
        
        # 测试聚合器
        print("测试漏洞聚合器...")
        result = vulnerability_aggregator.aggregate_vulnerabilities()
        if result['status'] == 'success':
            print(f"✓ 聚合成功: {result['aggregated_count']} 个独特漏洞")
        else:
            print(f"✗ 聚合失败: {result['message']}")
        
        # 测试统计
        print("测试统计功能...")
        stats = vulnerability_aggregator.get_aggregated_statistics()
        print(f"✓ 统计功能正常: {len(stats)} 个风险等级")
        
        # 测试Top5
        print("测试Top5功能...")
        top5 = vulnerability_aggregator.get_top_vulnerabilities(5)
        print(f"✓ Top5功能正常: {len(top5)} 个漏洞")
        
        # 测试报告生成器
        print("测试报告生成器...")
        report_result = report_generator.generate_remediation_report()
        if report_result['status'] == 'success':
            print(f"✓ 报告生成成功: {report_result['filename']}")
        else:
            print(f"✗ 报告生成失败: {report_result['message']}")
        
        # 测试扫描器管理器
        print("测试扫描器管理器...")
        print(f"✓ 支持的扫描器: {list(scanner_manager.supported_scanners.keys())}")
        
    except Exception as e:
        print(f"✗ 漏洞管理器测试失败: {e}")

def test_knowledge_graph():
    """测试知识图谱"""
    print("\n=== 测试知识图谱 ===")
    
    try:
        from knowledge_graph import knowledge_graph
        
        # 测试知识图谱构建
        print("测试知识图谱构建...")
        knowledge_graph.build_graph_from_database()
        print(f"✓ 知识图谱构建完成")
        
        # 测试智能扫描建议
        print("测试智能扫描建议...")
        suggestions = knowledge_graph.suggest_scan_parameters("192.168.1.1")
        print(f"✓ 智能建议正常: {len(suggestions['ports'])} 个推荐端口")
        
        # 测试漏洞预测
        print("测试漏洞预测...")
        target_info = {
            'open_ports': [80, 443, 22],
            'services': ['http', 'https', 'ssh']
        }
        predictions = knowledge_graph.predict_vulnerabilities(target_info)
        print(f"✓ 漏洞预测正常: {len(predictions)} 个预测")
        
    except Exception as e:
        print(f"✗ 知识图谱测试失败: {e}")

def test_sample_data():
    """插入测试数据"""
    print("\n=== 插入测试数据 ===")
    
    base_dir = os.path.dirname(os.path.abspath(__file__))
    db_path = os.path.join(base_dir, 'database.db')
    
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    # 插入一些测试漏洞数据
    sample_vulns = [
        ('192.168.1.1', 80, 'HTTP', 'SQL注入漏洞', 'High', '网站存在SQL注入漏洞，攻击者可通过构造恶意SQL语句获取数据库信息', '使用参数化查询，对用户输入进行严格验证和过滤', 'manual'),
        ('192.168.1.1', 443, 'HTTPS', 'SSL Heartbleed', 'Critical', 'OpenSSL存在Heartbleed漏洞，可能导致内存信息泄露', '升级OpenSSL到最新版本', 'scanner'),
        ('192.168.1.2', 22, 'SSH', '弱密码', 'Medium', 'SSH服务使用弱密码，容易被暴力破解', '使用强密码策略，启用密钥认证', 'scanner'),
        ('192.168.1.3', 3306, 'MySQL', '未授权访问', 'High', 'MySQL数据库存在未授权访问漏洞', '配置数据库访问权限，设置强密码', 'scanner'),
        ('192.168.1.4', 445, 'SMB', 'MS17-010', 'Critical', '存在永恒之蓝漏洞，可能导致远程代码执行', '安装MS17-010安全补丁', 'scanner'),
    ]
    
    for vuln in sample_vulns:
        cursor.execute('''
            INSERT OR IGNORE INTO vuln 
            (ip, port, protocol, vuln_name, severity, description, solution, source)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ''', vuln)
    
    conn.commit()
    conn.close()
    print("✓ 测试数据插入完成")

def test_flask_app():
    """测试Flask应用"""
    print("\n=== 测试Flask应用 ===")
    
    try:
        from app_new import app
        print("✓ Flask应用导入成功")
        
        # 测试应用配置
        print(f"✓ 数据库路径: {app.config.get('DB_PATH', '默认路径')}")
        
        # 测试路由
        with app.test_client() as client:
            # 测试主页
            response = client.get('/')
            if response.status_code == 200:
                print("✓ 主页路由正常")
            else:
                print(f"✗ 主页路由异常: {response.status_code}")
            
            # 测试API端点
            api_endpoints = [
                '/api/vuln/statistics',
                '/api/vuln/top5',
                '/api/vuln/aggregated',
                '/api/scanner/config',
                '/api/knowledge_graph/status'
            ]
            
            for endpoint in api_endpoints:
                try:
                    response = client.get(endpoint)
                    if response.status_code == 200:
                        print(f"✓ API端点 {endpoint} 正常")
                    else:
                        print(f"✗ API端点 {endpoint} 异常: {response.status_code}")
                except Exception as e:
                    print(f"✗ API端点 {endpoint} 错误: {e}")
        
    except Exception as e:
        print(f"✗ Flask应用测试失败: {e}")

def main():
    """主测试函数"""
    print("开始漏洞管理系统集成测试...")
    print(f"测试时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    
    # 运行所有测试
    test_database_schema()
    test_sample_data()
    test_vulnerability_manager()
    test_knowledge_graph()
    test_flask_app()
    
    print("\n=== 测试完成 ===")
    print("所有核心功能已测试完成。请检查是否有错误信息。")
    print("要启动Web应用，请运行: python app_new.py")

if __name__ == '__main__':
    main()