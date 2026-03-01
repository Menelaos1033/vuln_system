import sqlite3
import json
from datetime import datetime
from typing import Dict, List, Set, Optional
from neo4j import GraphDatabase
import requests

class Neo4jKnowledgeGraph:
    """基于Neo4j的漏洞知识图谱实现"""
    
    def __init__(self, uri: str = "bolt://localhost:7687", user: str = "neo4j", password: str = "password"):
        self.driver = GraphDatabase.driver(uri, auth=(user, password))
        self.knowledge_base = self._load_knowledge_base()
    
    def _load_knowledge_base(self) -> Dict:
        """加载漏洞知识库"""
        return {
            'vulnerability_patterns': {
                'sql_injection': {
                    'keywords': ['sql', 'injection', 'sqli', 'union', 'select'],
                    'ports': [80, 443, 8080, 3306, 1433],
                    'services': ['http', 'https', 'mysql', 'mssql'],
                    'severity': 'High',
                    'cvss_range': [7.0, 10.0]
                },
                'xss': {
                    'keywords': ['xss', 'cross-site', 'script', 'javascript', 'html'],
                    'ports': [80, 443, 8080],
                    'services': ['http', 'https'],
                    'severity': 'Medium',
                    'cvss_range': [4.0, 7.0]
                },
                'rce': {
                    'keywords': ['rce', 'remote', 'code', 'execution', 'command'],
                    'ports': [22, 23, 445, 135, 139],
                    'services': ['ssh', 'telnet', 'smb', 'rpc'],
                    'severity': 'Critical',
                    'cvss_range': [9.0, 10.0]
                },
                'buffer_overflow': {
                    'keywords': ['buffer', 'overflow', 'stack', 'heap', 'bof'],
                    'ports': [21, 22, 23, 80],
                    'services': ['ftp', 'ssh', 'telnet', 'http'],
                    'severity': 'High',
                    'cvss_range': [7.0, 9.0]
                },
                'directory_traversal': {
                    'keywords': ['directory', 'traversal', 'path', '../', '..\\'],
                    'ports': [80, 443, 8080],
                    'services': ['http', 'https'],
                    'severity': 'Medium',
                    'cvss_range': [5.0, 8.0]
                },
                'weak_password': {
                    'keywords': ['weak', 'password', 'brute', 'force', 'default'],
                    'ports': [21, 22, 23, 3306, 3389],
                    'services': ['ftp', 'ssh', 'telnet', 'mysql', 'rdp'],
                    'severity': 'Medium',
                    'cvss_range': [4.0, 7.0]
                }
            },
            'service_vulnerabilities': {
                'apache': ['apache', 'httpd', 'mod_php'],
                'nginx': ['nginx'],
                'iis': ['iis', 'microsoft-iis'],
                'tomcat': ['tomcat', 'apache-tomcat'],
                'mysql': ['mysql', 'mariadb'],
                'mssql': ['mssql', 'sql-server', 'microsoft-sql'],
                'ssh': ['ssh', 'openssh', 'libssh'],
                'ftp': ['ftp', 'vsftpd', 'proftpd']
            },
            'cve_patterns': {
                'cve_format': r'CVE-\d{4}-\d{4,}',
                'common_prefixes': ['CVE', 'MS', 'KB', 'SA']
            }
        }
    
    def build_graph_from_database(self, sqlite_db_path: str = 'database.db'):
        """从SQLite数据库构建Neo4j知识图谱"""
        # 连接到SQLite数据库
        conn = sqlite3.connect(sqlite_db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        try:
            # 获取所有漏洞数据
            cursor.execute("""
                SELECT DISTINCT ip, port, protocol, vuln_name, severity, description
                FROM vuln
            """)
            
            vuln_data = cursor.fetchall()
            
            # 清除现有的图数据
            self._clear_graph()
            
            # 构建图谱节点和边
            for vuln in vuln_data:
                with self.driver.session() as session:
                    # 创建IP节点
                    session.execute_write(self._create_ip_node, vuln['ip'])
                    
                    # 创建端口节点
                    session.execute_write(self._create_port_node, vuln['port'])
                    
                    # 创建服务节点
                    session.execute_write(self._create_service_node, vuln['protocol'])
                    
                    # 创建漏洞节点
                    session.execute_write(self._create_vulnerability_node, 
                                       vuln['vuln_name'], vuln['severity'], vuln['description'])
                    
                    # 创建严重等级节点
                    session.execute_write(self._create_severity_node, vuln['severity'])
                    
                    # 创建边关系
                    session.execute_write(self._create_edge, 'IP', vuln['ip'], 'has_port', 'Port', vuln['port'])
                    session.execute_write(self._create_edge, 'Port', vuln['port'], 'runs_service', 'Service', vuln['protocol'])
                    session.execute_write(self._create_edge, 'Port', vuln['port'], 'has_vulnerability', 'Vulnerability', vuln['vuln_name'])
                    session.execute_write(self._create_edge, 'Vulnerability', vuln['vuln_name'], 'has_severity', 'Severity', vuln['severity'])
                    
                    # 分析漏洞描述，提取关键词
                    keywords = self._extract_keywords(vuln['description'])
                    for keyword in keywords:
                        session.execute_write(self._create_keyword_node, keyword)
                        session.execute_write(self._create_edge, 'Vulnerability', vuln['vuln_name'], 'related_to', 'Keyword', keyword)
            
            print(f"Neo4j知识图谱构建完成，处理了 {len(vuln_data)} 条漏洞数据")
            
        except Exception as e:
            print(f"构建Neo4j知识图谱失败: {e}")
        finally:
            conn.close()
    
    def _clear_graph(self):
        """清除图数据库中的所有数据"""
        with self.driver.session() as session:
            session.run("MATCH (n) DETACH DELETE n")
    
    def _create_ip_node(self, tx, ip):
        """创建IP节点"""
        tx.run("MERGE (i:IP {address: $ip})", ip=ip)
    
    def _create_port_node(self, tx, port):
        """创建端口节点"""
        tx.run("MERGE (p:Port {number: $port})", port=port)
    
    def _create_service_node(self, tx, service):
        """创建服务节点"""
        tx.run("MERGE (s:Service {name: $service})", service=service)
    
    def _create_vulnerability_node(self, tx, vuln_name, severity, description):
        """创建漏洞节点"""
        tx.run("MERGE (v:Vulnerability {name: $vuln_name}) "
               "SET v.severity = $severity, v.description = $description",
               vuln_name=vuln_name, severity=severity, description=description)
    
    def _create_severity_node(self, tx, severity):
        """创建严重等级节点"""
        tx.run("MERGE (s:Severity {level: $severity})", severity=severity)
    
    def _create_keyword_node(self, tx, keyword):
        """创建关键词节点"""
        tx.run("MERGE (k:Keyword {word: $keyword})", keyword=keyword)
    
    def _create_edge(self, tx, source_label, source_id, relationship, target_label, target_id):
        """创建节点间的关系"""
        if source_label == 'IP':
            source_match = f"(a:{source_label} {{address: $source_id}})"
        elif source_label == 'Port':
            source_match = f"(a:{source_label} {{number: $source_id}})"
        else:
            source_match = f"(a:{source_label} {{name: $source_id}})"
        
        if target_label == 'IP':
            target_match = f"(b:{target_label} {{address: $target_id}})"
        elif target_label == 'Port':
            target_match = f"(b:{target_label} {{number: $target_id}})"
        else:
            target_match = f"(b:{target_label} {{name: $target_id}})"
        
        tx.run(f"{source_match} MERGE (a)-[r:{relationship}]->(b)",
               source_id=source_id, target_id=target_id)
    
    def _extract_keywords(self, description: str) -> List[str]:
        """从描述中提取关键词"""
        keywords = []
        description_lower = description.lower()
        
        for pattern, data in self.knowledge_base['vulnerability_patterns'].items():
            for keyword in data['keywords']:
                if keyword.lower() in description_lower:
                    keywords.append(keyword)
        
        return list(set(keywords))  # 去重
    
    def get_intelligent_scan_targets(self, ip_range: str) -> List[Dict]:
        """基于Neo4j知识图谱生成智能扫描目标"""
        targets = []
        
        # 分析历史数据，找出高风险端口和服务
        high_risk_services = self._get_high_risk_services()
        
        # 基于知识库生成扫描建议
        for service, vuln_patterns in high_risk_services.items():
            for pattern in vuln_patterns:
                target = {
                    'ip_range': ip_range,
                    'ports': pattern.get('ports', []),
                    'services': pattern.get('services', []),
                    'vulnerability_type': pattern.get('type', 'unknown'),
                    'priority': self._calculate_priority(pattern),
                    'reason': f"基于历史数据，{service}服务存在{pattern.get('type')}风险"
                }
                targets.append(target)
        
        return sorted(targets, key=lambda x: x['priority'], reverse=True)
    
    def _get_high_risk_services(self) -> Dict:
        """从Neo4j获取高风险服务"""
        high_risk_services = {}
        
        try:
            with self.driver.session() as session:
                # 查询高风险服务
                result = session.run("""
                    MATCH (s:Service)<-[:runs_service]-(p:Port)-[:has_vulnerability]->(v:Vulnerability)-[:has_severity]->(sv:Severity)
                    WHERE sv.level IN ['Critical', 'High']
                    RETURN s.name AS service, sv.level AS severity, COUNT(v) AS count
                    ORDER BY count DESC
                """)
                
                for record in result:
                    service = record['service']
                    severity = record['severity']
                    
                    if service not in high_risk_services:
                        high_risk_services[service] = []
                    
                    # 查找匹配的漏洞模式
                    patterns = self._match_vulnerability_patterns(service, severity)
                    high_risk_services[service].extend(patterns)
        
        except Exception as e:
            print(f"获取高风险服务失败: {e}")
        
        return high_risk_services
    
    def _match_vulnerability_patterns(self, service: str, severity: str) -> List[Dict]:
        """匹配漏洞模式"""
        patterns = []
        service_lower = service.lower()
        
        for vuln_type, pattern_data in self.knowledge_base['vulnerability_patterns'].items():
            # 检查服务是否匹配
            if any(svc.lower() in service_lower for svc in pattern_data.get('services', [])):
                # 检查严重等级是否匹配
                if pattern_data.get('severity') == severity:
                    patterns.append({
                        'type': vuln_type,
                        'ports': pattern_data.get('ports', []),
                        'services': pattern_data.get('services', []),
                        'severity': severity,
                        'confidence': 0.8
                    })
        
        return patterns
    
    def _calculate_priority(self, pattern: Dict) -> float:
        """计算扫描优先级"""
        severity_scores = {
            'Critical': 10.0,
            'High': 7.0,
            'Medium': 4.0,
            'Low': 2.0,
            'Info': 1.0
        }
        
        base_score = severity_scores.get(pattern.get('severity', 'Medium'), 4.0)
        confidence = pattern.get('confidence', 0.5)
        
        return base_score * confidence
    
    def suggest_scan_parameters(self, target_ip: str) -> Dict:
        """建议扫描参数"""
        suggestions = {
            'ports': [],
            'scripts': [],
            'intensity': 'normal',
            'estimated_time': '30分钟'
        }
        
        # 基于历史数据建议端口
        historical_ports = self._get_historical_ports(target_ip)
        suggestions['ports'] = list(set(historical_ports + [80, 443, 22, 21, 3306, 1433]))
        
        # 基于服务类型建议脚本
        historical_services = self._get_historical_services(target_ip)
        for service in historical_services:
            scripts = self._get_recommended_scripts(service)
            suggestions['scripts'].extend(scripts)
        
        # 基于风险等级调整扫描强度
        risk_level = self._assess_target_risk(target_ip)
        suggestions['intensity'] = risk_level
        
        return suggestions
    
    def _get_historical_ports(self, target_ip: str) -> List[int]:
        """从Neo4j获取历史端口数据"""
        ports = []
        
        try:
            with self.driver.session() as session:
                result = session.run("""
                    MATCH (i:IP {address: $target_ip})-[:has_port]->(p:Port)
                    RETURN p.number AS port
                    ORDER BY p.number
                """, target_ip=target_ip)
                
                ports = [record['port'] for record in result]
        
        except Exception as e:
            print(f"获取历史端口失败: {e}")
        
        return ports
    
    def _get_historical_services(self, target_ip: str) -> List[str]:
        """从Neo4j获取历史服务数据"""
        services = []
        
        try:
            with self.driver.session() as session:
                result = session.run("""
                    MATCH (i:IP {address: $target_ip})-[:has_port]->(p:Port)-[:runs_service]->(s:Service)
                    RETURN DISTINCT s.name AS service
                """, target_ip=target_ip)
                
                services = [record['service'] for record in result]
        
        except Exception as e:
            print(f"获取历史服务失败: {e}")
        
        return services
    
    def _get_recommended_scripts(self, service: str) -> List[str]:
        """获取推荐的Nmap脚本"""
        script_mappings = {
            'http': ['http-vuln-cve2017-5638', 'http-vuln-cve2017-1001000', 'http-vuln-misfortune-cookie'],
            'ssh': ['ssh-vuln-cve2021-41617', 'ssh-auth-methods'],
            'ftp': ['ftp-vuln-cve2010-4221', 'ftp-anon'],
            'mysql': ['mysql-vuln-cve2012-2122', 'mysql-enum'],
            'smb': ['smb-vuln-ms17-010', 'smb-vuln-ms08-067'],
            'smtp': ['smtp-vuln-cve2011-1764', 'smtp-enum-users']
        }
        
        service_lower = service.lower()
        for key, scripts in script_mappings.items():
            if key in service_lower:
                return scripts
        
        return []
    
    def _assess_target_risk(self, target_ip: str) -> str:
        """评估目标风险等级"""
        risk_score = 0
        severity_weights = {
            'Critical': 10,
            'High': 7,
            'Medium': 4,
            'Low': 2,
            'Info': 1
        }
        
        try:
            with self.driver.session() as session:
                result = session.run("""
                    MATCH (i:IP {address: $target_ip})-[:has_port]->(p:Port)-[:has_vulnerability]->(v:Vulnerability)-[:has_severity]->(sv:Severity)
                    RETURN sv.level AS severity, COUNT(v) AS count
                """, target_ip=target_ip)
                
                for record in result:
                    severity = record['severity']
                    count = record['count']
                    weight = severity_weights.get(severity, 1)
                    risk_score += weight * count
        
        except Exception as e:
            print(f"评估目标风险失败: {e}")
            return 'normal'
        
        # 根据风险评分确定扫描强度
        if risk_score > 50:
            return 'intensive'
        elif risk_score > 20:
            return 'aggressive'
        else:
            return 'normal'
    
    def predict_vulnerabilities(self, target_info: Dict) -> List[Dict]:
        """基于Neo4j知识图谱预测可能的漏洞"""
        predictions = []
        
        # 分析目标信息
        open_ports = target_info.get('open_ports', [])
        services = target_info.get('services', [])
        
        for port in open_ports:
            for vuln_pattern, pattern_data in self.knowledge_base['vulnerability_patterns'].items():
                if port in pattern_data.get('ports', []):
                    prediction = {
                        'vulnerability_type': vuln_pattern,
                        'predicted_severity': pattern_data.get('severity', 'Medium'),
                        'reason': f"端口 {port} 历史上存在 {vuln_pattern} 漏洞",
                        'confidence': 0.7,
                        'suggested_checks': self._get_suggested_checks(vuln_pattern)
                    }
                    predictions.append(prediction)
        
        for service in services:
            service_lower = service.lower()
            for vuln_pattern, pattern_data in self.knowledge_base['vulnerability_patterns'].items():
                if any(svc.lower() in service_lower for svc in pattern_data.get('services', [])):
                    prediction = {
                        'vulnerability_type': vuln_pattern,
                        'predicted_severity': pattern_data.get('severity', 'Medium'),
                        'reason': f"服务 {service} 可能存在 {vuln_pattern} 漏洞",
                        'confidence': 0.8,
                        'suggested_checks': self._get_suggested_checks(vuln_pattern)
                    }
                    predictions.append(prediction)
        
        # 按置信度排序
        return sorted(predictions, key=lambda x: x['confidence'], reverse=True)
    
    def _get_suggested_checks(self, vuln_type: str) -> List[str]:
        """获取建议的检查项"""
        check_mappings = {
            'sql_injection': ['检查输入验证', '测试参数化查询', '检查错误信息泄露'],
            'xss': ['检查输出编码', '测试输入过滤', '检查CSP策略'],
            'rce': ['检查命令注入', '验证文件上传', '检查权限设置'],
            'buffer_overflow': ['检查边界验证', '测试长输入', '检查内存管理'],
            'directory_traversal': ['检查路径验证', '测试../序列', '检查文件权限'],
            'weak_password': ['测试默认凭据', '检查密码策略', '验证账户锁定']
        }
        
        return check_mappings.get(vuln_type, ['进行一般性安全检查'])
    
    def close(self):
        """关闭Neo4j驱动连接"""
        self.driver.close()
    
    def import_nvd_data(self, api_url: str = "http://localhost:5001/import/nvd") -> Dict:
        """通过API导入NVD数据到知识图谱"""
        try:
            response = requests.post(api_url)
            response.raise_for_status()
            return response.json()
        except requests.exceptions.RequestException as e:
            print(f"导入NVD数据失败: {e}")
            return {"status": "error", "message": str(e)}
    
    def get_knowledge_graph_stats(self, api_url: str = "http://localhost:5001/stats") -> Dict:
        """通过API获取知识图谱统计信息"""
        try:
            response = requests.get(api_url)
            response.raise_for_status()
            return response.json()
        except requests.exceptions.RequestException as e:
            print(f"获取统计信息失败: {e}")
            return {"status": "error", "message": str(e)}
    
    def query_vulnerability(self, cve_id: str, api_url: str = "http://localhost:5001/query") -> Dict:
        """通过API查询漏洞信息"""
        try:
            response = requests.get(f"{api_url}?cve={cve_id}")
            response.raise_for_status()
            return response.json()
        except requests.exceptions.RequestException as e:
            print(f"查询漏洞信息失败: {e}")
            return {"status": "error", "message": str(e)}
    
    def import_vulnerability(self, vulnerability_data: Dict, api_url: str = "http://localhost:5001/import") -> Dict:
        """通过API导入漏洞数据"""
        try:
            response = requests.post(api_url, json=vulnerability_data)
            response.raise_for_status()
            return response.json()
        except requests.exceptions.RequestException as e:
            print(f"导入漏洞数据失败: {e}")
            return {"status": "error", "message": str(e)}


# 使用Neo4j实现的单例实例
knowledge_graph = Neo4jKnowledgeGraph(uri="bolt://localhost:7687", user="neo4j", password="password")