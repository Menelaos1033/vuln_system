#!/usr/bin/env python3
"""
修复数据库架构问题的脚本
"""

import sqlite3
import os
import json

def fix_database_schema():
    """修复数据库架构"""
    base_dir = os.path.dirname(os.path.abspath(__file__))
    db_path = os.path.join(base_dir, 'database.db')
    
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    print("=== 修复数据库架构 ===")
    
    # 1. 检查vuln_aggregate表结构
    cursor.execute("PRAGMA table_info(vuln_aggregate)")
    columns = [column[1] for column in cursor.fetchall()]
    print(f"当前vuln_aggregate表列: {columns}")
    
    # 如果表已存在但结构不对，先删除重建
    if 'description' not in columns or 'solution' not in columns or 'affected_hosts' not in columns:
        print("检测到表结构不完整，需要重建vuln_aggregate表")
        cursor.execute("DROP TABLE vuln_aggregate")
        conn.commit()
        
        # 重新创建正确的表结构
        cursor.execute('''
            CREATE TABLE vuln_aggregate (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                vuln_name TEXT UNIQUE NOT NULL,
                severity TEXT NOT NULL,
                description TEXT,
                solution TEXT,
                affected_hosts TEXT,  -- JSON格式存储受影响的主机列表
                affected_ports TEXT,   -- JSON格式存储受影响的端口列表
                count INTEGER DEFAULT 1,
                first_seen TEXT DEFAULT CURRENT_TIMESTAMP,
                last_seen TEXT DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        print("✓ vuln_aggregate表已重建")
    
    # 2. 检查vuln_fix表结构
    cursor.execute("PRAGMA table_info(vuln_fix)")
    columns = [column[1] for column in cursor.fetchall()]
    print(f"当前vuln_fix表列: {columns}")
    
    if 'severity' not in columns:
        print("添加severity列到vuln_fix表")
        cursor.execute("ALTER TABLE vuln_fix ADD COLUMN severity TEXT")
        print("✓ severity列已添加")
    
    # 3. 重新初始化数据
    print("\n=== 重新初始化数据 ===")
    
    # 清空表
    cursor.execute("DELETE FROM vuln_aggregate")
    cursor.execute("DELETE FROM vuln_fix")
    print("✓ 数据表已清空")
    
    # 从vuln表重新聚合数据
    # 首先检查vuln表的结构
    cursor.execute("PRAGMA table_info(vuln)")
    vuln_columns = [column[1] for column in cursor.fetchall()]
    print(f"vuln表列: {vuln_columns}")
    
    # 构建查询语句，处理可能缺少的列
    query_columns = []
    if 'description' in vuln_columns:
        query_columns.append('description')
    else:
        query_columns.append("'' as description")
    
    if 'solution' in vuln_columns:
        query_columns.append('solution')
    else:
        query_columns.append("'' as solution")
    
    query = f"""
        SELECT vuln_name, severity, {', '.join(query_columns)}, ip, port, create_time
        FROM vuln
        ORDER BY create_time
    """
    
    cursor.execute(query)
    rows = cursor.fetchall()
    print(f"从vuln表读取到 {len(rows)} 条记录")
    
    # 重新聚合
    agg_map = {}
    for row in rows:
        if 'description' in vuln_columns and 'solution' in vuln_columns:
            vuln_name, severity, description, solution, ip, port, create_time = row
        else:
            vuln_name, severity, description, solution, ip, port, create_time = row[0], row[1], row[2] or '', row[3] or '', row[4], row[5], row[6]
        
        if vuln_name not in agg_map:
            agg_map[vuln_name] = {
                'vuln_name': vuln_name,
                'severity': severity,
                'description': description or '',
                'solution': solution or '',
                'affected_hosts': [ip],
                'affected_ports': [f"{ip}:{port}"],
                'count': 1,
                'first_seen': create_time,
                'last_seen': create_time
            }
        else:
            agg_map[vuln_name]['count'] += 1
            
            # 取最高严重等级
            severity_weights = {'Critical': 4, 'High': 3, 'Medium': 2, 'Low': 1, 'Info': 0}
            current_severity_weight = severity_weights.get(severity, 0)
            existing_severity_weight = severity_weights.get(agg_map[vuln_name]['severity'], 0)
            
            if current_severity_weight > existing_severity_weight:
                agg_map[vuln_name]['severity'] = severity
            
            # 添加受影响的主机和端口
            if ip not in agg_map[vuln_name]['affected_hosts']:
                agg_map[vuln_name]['affected_hosts'].append(ip)
            
            port_key = f"{ip}:{port}"
            if port_key not in agg_map[vuln_name]['affected_ports']:
                agg_map[vuln_name]['affected_ports'].append(port_key)
            
            # 合并描述信息
            if description and description not in agg_map[vuln_name]['description']:
                agg_map[vuln_name]['description'] += f"; {description}"
            
            # 合并解决方案
            if solution and solution not in agg_map[vuln_name]['solution']:
                agg_map[vuln_name]['solution'] += f"\n{solution}"
            
            # 更新最后出现时间
            agg_map[vuln_name]['last_seen'] = create_time
    
    print(f"聚合后得到 {len(agg_map)} 个独特漏洞")
    
    # 插入聚合结果
    for item in agg_map.values():
        cursor.execute("""
            INSERT INTO vuln_aggregate 
            (vuln_name, severity, description, solution, affected_hosts, affected_ports, count, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            item['vuln_name'], item['severity'], item['description'],
            item['solution'], json.dumps(item['affected_hosts']), 
            json.dumps(item['affected_ports']), item['count'], 
            item['first_seen'], item['last_seen']
        ))
    
    # 初始化vuln_fix表
    for vuln_name, data in agg_map.items():
        cursor.execute("""
            INSERT OR IGNORE INTO vuln_fix 
            (vuln_name, severity, status, suggestion)
            VALUES (?, ?, ?, ?)
        """, (vuln_name, data['severity'], '未整改', ''))
    
    conn.commit()
    conn.close()
    
    print("✓ 数据重新初始化完成")
    print("✓ 数据库架构修复完成")

if __name__ == '__main__':
    fix_database_schema()