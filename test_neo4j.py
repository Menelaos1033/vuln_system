#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
测试Neo4j知识图谱功能
"""

import sys
from knowledge_graph import Neo4jKnowledgeGraph

def test_neo4j_knowledge_graph():
    """测试Neo4j知识图谱功能"""
    print("=== 测试Neo4j知识图谱功能 ===")
    
    try:
        # 创建Neo4j知识图谱实例
        # 注意：需要先启动Neo4j服务
        # 可以根据实际情况修改连接参数
        kg = Neo4jKnowledgeGraph(
            uri="bolt://localhost:7687",
            user="neo4j",
            password="password"
        )
        
        print("✓ Neo4j知识图谱实例创建成功")
        
        # 测试从数据库构建知识图谱
        print("\n正在从数据库构建Neo4j知识图谱...")
        kg.build_graph_from_database()
        print("✓ 知识图谱构建成功")
        
        # 测试智能扫描目标生成
        print("\n测试智能扫描目标生成...")
        scan_targets = kg.get_intelligent_scan_targets("192.168.1.0/24")
        print(f"✓ 生成了 {len(scan_targets)} 个扫描目标")
        if scan_targets:
            print(f"  第一个目标: {scan_targets[0]['vulnerability_type']} (优先级: {scan_targets[0]['priority']:.2f})")
        
        # 测试扫描参数建议
        print("\n测试扫描参数建议...")
        scan_params = kg.suggest_scan_parameters("192.168.1.1")
        print(f"✓ 生成了扫描参数: 端口{len(scan_params['ports'])}个, 脚本{len(scan_params['scripts'])}个, 强度{scan_params['intensity']}")
        
        # 测试漏洞预测
        print("\n测试漏洞预测...")
        target_info = {
            'open_ports': [80, 443, 22, 3306],
            'services': ['http', 'https', 'ssh', 'mysql']
        }
        predictions = kg.predict_vulnerabilities(target_info)
        print(f"✓ 预测了 {len(predictions)} 个可能的漏洞")
        if predictions:
            print(f"  第一个预测: {predictions[0]['vulnerability_type']} (置信度: {predictions[0]['confidence']:.2f})")
        
        # 关闭Neo4j连接
        kg.close()
        print("\n✓ Neo4j连接已关闭")
        
        print("\n=== Neo4j知识图谱测试完成 ===")
        print("所有测试通过!")
        return True
        
    except Exception as e:
        print(f"\n✗ 测试失败: {e}")
        print("请确保Neo4j服务已启动，并且连接参数正确")
        return False

if __name__ == "__main__":
    success = test_neo4j_knowledge_graph()
    sys.exit(0 if success else 1)