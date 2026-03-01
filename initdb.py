import sqlite3
import os

def init_db():
    """初始化数据库，创建所有必要的表"""
    base_dir = os.path.dirname(os.path.abspath(__file__))
    db_path = os.path.join(base_dir, 'database.db')
    
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    # 原始漏洞表（保留用于扫描结果存储）
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS vuln (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL,
            port INTEGER,
            protocol TEXT,
            vuln_name TEXT NOT NULL,
            severity TEXT NOT NULL,
            description TEXT,
            solution TEXT,
            source TEXT DEFAULT 'scanner',
            create_time TEXT DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # 聚合后的漏洞表（用于去重聚合功能）
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS vuln_aggregate (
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
    
    # 漏洞整改状态表
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS vuln_fix (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            vuln_name TEXT NOT NULL,
            severity TEXT,
            status TEXT DEFAULT '未整改',
            suggestion TEXT,
            update_time TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(vuln_name)
        )
    ''')
    
    # 扫描历史记录表
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT NOT NULL,
            scanner_type TEXT NOT NULL,
            start_time TEXT DEFAULT CURRENT_TIMESTAMP,
            end_time TEXT,
            status TEXT DEFAULT 'running',
            vuln_count INTEGER DEFAULT 0,
            result_file TEXT,
            scan_parameters TEXT  -- JSON格式存储扫描参数
        )
    ''')
    
    # 知识图谱节点表（用于存储知识图谱数据）
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS kg_nodes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            node_id TEXT UNIQUE NOT NULL,
            node_type TEXT NOT NULL,
            name TEXT,
            properties TEXT,  -- JSON格式存储节点属性
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # 知识图谱边表
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS kg_edges (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_node TEXT NOT NULL,
            target_node TEXT NOT NULL,
            relationship TEXT NOT NULL,
            properties TEXT,  -- JSON格式存储边属性
            weight REAL DEFAULT 1.0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            UNIQUE(source_node, target_node, relationship)
        )
    ''')
    
    # 漏洞知识库表
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS vuln_knowledge_base (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            vuln_type TEXT NOT NULL,
            keywords TEXT,  -- JSON格式存储关键词
            affected_services TEXT,  -- JSON格式存储受影响的服务
            common_ports TEXT,  -- JSON格式存储常见端口
            severity_level TEXT,
            cvss_range TEXT,
            detection_methods TEXT,  -- JSON格式存储检测方法
            remediation_suggestions TEXT,  -- JSON格式存储整改建议
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # 创建索引以提高查询性能
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_vuln_ip ON vuln(ip)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_vuln_severity ON vuln(severity)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_vuln_name ON vuln(vuln_name)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_vuln_aggregate_name ON vuln_aggregate(vuln_name)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_vuln_aggregate_severity ON vuln_aggregate(severity)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_vuln_fix_name ON vuln_fix(vuln_name)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_vuln_fix_status ON vuln_fix(status)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_scan_history_target ON scan_history(target)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_scan_history_status ON scan_history(status)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_kg_nodes_type ON kg_nodes(node_type)')
    cursor.execute('CREATE INDEX IF NOT EXISTS idx_kg_edges_relationship ON kg_edges(relationship)')
    
    # 插入默认的漏洞知识库数据
    default_knowledge_data = [
        {
            'vuln_type': 'sql_injection',
            'keywords': '["sql", "injection", "sqli", "union", "select", "union select", "or 1=1"]',
            'affected_services': '["http", "https", "mysql", "mssql", "postgresql"]',
            'common_ports': '[80, 443, 8080, 3306, 1433, 5432]',
            'severity_level': 'High',
            'cvss_range': '[7.0, 10.0]',
            'detection_methods': '["参数测试", "错误注入", "联合查询", "布尔盲注", "时间盲注"]',
            'remediation_suggestions': '["使用参数化查询", "输入验证", "最小权限原则", "Web应用防火墙"]'
        },
        {
            'vuln_type': 'xss',
            'keywords': '["xss", "cross-site", "script", "javascript", "html", "<script>", "alert()"]',
            'affected_services': '["http", "https"]',
            'common_ports': '[80, 443, 8080]',
            'severity_level': 'Medium',
            'cvss_range': '[4.0, 7.0]',
            'detection_methods': '["输入测试", "输出检查", "DOM检查", "反射测试"]',
            'remediation_suggestions': '["输出编码", "输入过滤", "CSP策略", "XSS过滤器"]'
        },
        {
            'vuln_type': 'rce',
            'keywords': '["rce", "remote", "code", "execution", "command", "shell", "exec"]',
            'affected_services': '["ssh", "telnet", "smb", "rpc", "http"]',
            'common_ports': '[22, 23, 445, 135, 139, 80, 443]',
            'severity_level': 'Critical',
            'cvss_range': '[9.0, 10.0]',
            'detection_methods': '["命令注入测试", "参数检查", "文件上传测试", "权限检查"]',
            'remediation_suggestions': '["输入验证", "最小权限", "沙箱环境", "代码审计"]'
        },
        {
            'vuln_type': 'buffer_overflow',
            'keywords': '["buffer", "overflow", "stack", "heap", "bof", "segmentation", "crash"]',
            'affected_services': '["ftp", "ssh", "telnet", "http", "smtp"]',
            'common_ports': '[21, 22, 23, 80, 25]',
            'severity_level': 'High',
            'cvss_range': '[7.0, 9.0]',
            'detection_methods': '["长输入测试", "边界检查", "模糊测试", "静态分析"]',
            'remediation_suggestions': '["边界检查", "安全编程", "编译器保护", "地址随机化"]'
        },
        {
            'vuln_type': 'directory_traversal',
            'keywords': '["directory", "traversal", "path", "../", "..\\\\", "etc/passwd", "windows\\\\system32"]',
            'affected_services': '["http", "https", "ftp"]',
            'common_ports': '[80, 443, 8080, 21]',
            'severity_level': 'Medium',
            'cvss_range': '[5.0, 8.0]',
            'detection_methods': '["路径测试", "../序列", "文件访问测试"]',
            'remediation_suggestions': '["路径验证", "白名单", "文件权限", "chroot环境"]'
        },
        {
            'vuln_type': 'weak_password',
            'keywords': '["weak", "password", "brute", "force", "default", "admin", "123456"]',
            'affected_services': '["ssh", "ftp", "telnet", "rdp", "mysql", "http"]',
            'common_ports': '[22, 21, 23, 3389, 3306, 80]',
            'severity_level': 'Medium',
            'cvss_range': '[4.0, 7.0]',
            'detection_methods': '["字典攻击", "暴力破解", "默认凭据测试", "密码策略检查"]',
            'remediation_suggestions': '["强密码策略", "账户锁定", "多因素认证", "定期更换"]'
        }
    ]
    
    for data in default_knowledge_data:
        cursor.execute('''
            INSERT OR IGNORE INTO vuln_knowledge_base 
            (vuln_type, keywords, affected_services, common_ports, severity_level, cvss_range, detection_methods, remediation_suggestions)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            data['vuln_type'], data['keywords'], data['affected_services'], 
            data['common_ports'], data['severity_level'], data['cvss_range'], 
            data['detection_methods'], data['remediation_suggestions']
        ))
    
    # 插入一些示例扫描历史数据（可选）
    cursor.execute('''
        INSERT OR IGNORE INTO scan_history 
        (target, scanner_type, status, vuln_count, end_time)
        VALUES 
        ('192.168.1.0/24', 'nmap', 'completed', 15, datetime('now', '-1 day')),
        ('10.0.0.1', 'nmap', 'completed', 8, datetime('now', '-2 days')),
        ('172.16.0.0/16', 'nmap', 'completed', 23, datetime('now', '-3 days'))
    ''')
    
    conn.commit()
    conn.close()
    print("数据库初始化完成")

if __name__ == '__main__':
    init_db()