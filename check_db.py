import sqlite3
import os

# 获取数据库路径
db_path = os.path.join(os.path.dirname(__file__), 'database.db')

try:
    # 连接到数据库
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    # 获取scan_history表结构
    cursor.execute("PRAGMA table_info(scan_history)")
    print("scan_history表结构:")
    for row in cursor.fetchall():
        print(row)
    
    # 获取scan_history表的所有记录
    cursor.execute("SELECT * FROM scan_history")
    rows = cursor.fetchall()
    print(f"\nscan_history表共有 {len(rows)} 条记录:")
    for row in rows:
        print(row)
    
    # 获取不同的扫描任务数量
    cursor.execute("SELECT DISTINCT target, scan_type FROM scan_history")
    distinct_rows = cursor.fetchall()
    print(f"\n不同的扫描任务数量: {len(distinct_rows)}")
    for row in distinct_rows:
        print(row)
    
    # 关闭连接
    conn.close()
    print("\n数据库检查完成")
    
except Exception as e:
    print(f"数据库检查失败: {e}")
