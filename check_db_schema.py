import sqlite3

# 连接到数据库
conn = sqlite3.connect('database.db')
cursor = conn.cursor()

# 获取所有表
cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
tables = cursor.fetchall()
print("数据库中的表:")
for table in tables:
    print(f"- {table[0]}")

# 查看vuln_aggregate表的结构
print("\nvuln_aggregate表结构:")
cursor.execute("PRAGMA table_info(vuln_aggregate);")
columns = cursor.fetchall()
for column in columns:
    print(f"- {column[1]} ({column[2]})")

# 查看vuln_aggregate表中的数据样本
print("\nvuln_aggregate表数据样本:")
cursor.execute("SELECT * FROM vuln_aggregate LIMIT 2;")
samples = cursor.fetchall()
for sample in samples:
    print(f"- {sample}")
    print(f"  affected_hosts类型: {type(sample[4])}, 值: {sample[4]}")
    print(f"  affected_ports类型: {type(sample[5])}, 值: {sample[5]}")

# 关闭连接
conn.close()