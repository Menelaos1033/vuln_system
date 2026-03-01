#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import sqlite3
import json

def check_vuln_aggregate():
    """检查vuln_aggregate表的内容"""
    try:
        conn = sqlite3.connect('database.db')
        cursor = conn.cursor()
        
        print("=== vuln_aggregate表结构 ===")
        cursor.execute("PRAGMA table_info(vuln_aggregate)")
        columns = cursor.fetchall()
        for column in columns:
            print(column)
        
        print("\n=== vuln_aggregate表记录数量 ===")
        cursor.execute("SELECT COUNT(*) FROM vuln_aggregate")
        count = cursor.fetchone()[0]
        print(f"共有 {count} 条记录")
        
        if count > 0:
            print("\n=== 前5条记录 ===")
            cursor.execute("SELECT * FROM vuln_aggregate LIMIT 5")
            rows = cursor.fetchall()
            for row in rows:
                row_dict = dict(zip([col[1] for col in columns], row))
                # 解析JSON字段以便查看
                if row_dict.get('affected_hosts'):
                    try:
                        row_dict['affected_hosts'] = json.loads(row_dict['affected_hosts'])
                    except:
                        pass
                if row_dict.get('affected_ports'):
                    try:
                        row_dict['affected_ports'] = json.loads(row_dict['affected_ports'])
                    except:
                        pass
                print(row_dict)
        
        conn.close()
        return True
        
    except Exception as e:
        print(f"检查失败: {e}")
        return False

if __name__ == "__main__":
    check_vuln_aggregate()