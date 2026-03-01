import sqlite3
import requests
import json
from datetime import datetime, timedelta
from typing import Dict, List, Optional

class ThreatIntelligence:
    """威胁情报集成类"""
    
    def __init__(self):
        self.cve_api_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        
    def get_cve_info(self, cve_id: str) -> Optional[Dict]:
        """获取CVE详细信息"""
        try:
            response = requests.get(f"{self.cve_api_url}?cveId={cve_id}", timeout=10)
            if response.status_code == 200:
                return response.json()
        except requests.RequestException:
            pass
        return None
    
    def search_cve_by_keyword(self, keyword: str) -> List[Dict]:
        """根据关键词搜索CVE"""
        try:
            response = requests.get(
                f"{self.cve_api_url}?keywordSearch={keyword}", 
                timeout=15
            )
            if response.status_code == 200:
                data = response.json()
                return data.get('vulnerabilities', [])[:5]  # 返回前5个结果
        except requests.RequestException:
            pass
        return []

class RiskAssessment:
    """风险评估模型"""
    
    @staticmethod
    def calculate_risk_score(severity: str, count: int, cvss_score: float = 0.0) -> float:
        """计算风险评分"""
        severity_weights = {
            'Critical': 1.0,
            'High': 0.8,
            'Medium': 0.5,
            'Low': 0.3,
            'Info': 0.1
        }
        
        base_score = severity_weights.get(severity, 0.3)
        count_factor = min(count * 0.1, 2.0)  # 数量影响因子
        cvss_factor = cvss_score / 10.0 if cvss_score > 0 else base_score
        
        return round((base_score * 0.4 + count_factor * 0.3 + cvss_factor * 0.3) * 10, 2)
    
    @staticmethod
    def assess_business_impact(vuln_data: Dict) -> str:
        """评估业务影响"""
        severity = vuln_data.get('severity', 'Medium')
        count = vuln_data.get('count', 1)
        
        if severity == 'Critical' and count > 5:
            return "极高业务影响 - 可能导致系统瘫痪或数据泄露"
        elif severity == 'Critical' or (severity == 'High' and count > 10):
            return "高业务影响 - 可能影响核心业务功能"
        elif severity == 'High' or (severity == 'Medium' and count > 20):
            return "中等业务影响 - 可能影响部分业务功能"
        else:
            return "低业务影响 - 对业务影响有限"

class SecurityDashboard:
    """安全态势感知仪表板"""
    
    def __init__(self, db_path: str = 'database.db'):
        self.db_path = db_path
    
    def get_security_overview(self) -> Dict:
        """获取安全概览数据"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        # 漏洞统计
        cursor.execute("""
            SELECT severity, COUNT(*) as count 
            FROM vuln 
            GROUP BY severity
        """)
        severity_stats = {row['severity']: row['count'] for row in cursor.fetchall()}
        
        # 高风险漏洞
        cursor.execute("""
            SELECT vuln_name, severity, COUNT(*) as count
            FROM vuln 
            WHERE severity IN ('Critical', 'High')
            GROUP BY vuln_name, severity
            ORDER BY count DESC
            LIMIT 10
        """)
        high_risk_vulns = [dict(row) for row in cursor.fetchall()]
        
        # 整改状态统计
        cursor.execute("""
            SELECT status, COUNT(*) as count
            FROM vuln_fix
            GROUP BY status
        """)
        fix_status = {row['status']: row['count'] for row in cursor.fetchall()}
        
        conn.close()
        
        return {
            'severity_distribution': severity_stats,
            'high_risk_vulns': high_risk_vulns,
            'fix_status': fix_status,
            'total_vulns': sum(severity_stats.values()),
            'timestamp': datetime.now().isoformat()
        }
    
    def get_trend_analysis(self, days: int = 30) -> Dict:
        """获取趋势分析数据"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        end_date = datetime.now()
        start_date = end_date - timedelta(days=days)
        
        # 这里需要假设vuln表有create_time字段
        cursor.execute("""
            SELECT DATE(create_time) as date, severity, COUNT(*) as count
            FROM vuln 
            WHERE create_time >= ? AND create_time <= ?
            GROUP BY DATE(create_time), severity
            ORDER BY date
        """, (start_date.strftime('%Y-%m-%d'), end_date.strftime('%Y-%m-%d')))
        
        trend_data = {}
        for row in cursor.fetchall():
            date, severity, count = row
            if date not in trend_data:
                trend_data[date] = {}
            trend_data[date][severity] = count
        
        conn.close()
        return trend_data

class AutomatedRemediation:
    """自动化修复建议生成"""
    
    remediation_templates = {
        'sql_injection': {
            'title': 'SQL注入漏洞修复',
            'steps': [
                '使用参数化查询或预编译语句',
                '对用户输入进行严格的验证和过滤',
                '启用WAF防护规则',
                '定期进行安全代码审计'
            ],
            'priority': '紧急'
        },
        'xss': {
            'title': '跨站脚本漏洞修复',
            'steps': [
                '对输出数据进行HTML编码',
                '设置Content-Security-Policy头',
                '使用XSS防护库如DOMPurify',
                '启用HttpOnly cookie标志'
            ],
            'priority': '高'
        },
        'rce': {
            'title': '远程代码执行漏洞修复',
            'steps': [
                '立即更新到最新安全版本',
                '限制系统命令执行权限',
                '加强输入验证和过滤',
                '部署网络隔离措施'
            ],
            'priority': '紧急'
        }
    }
    
    @staticmethod
    def generate_remediation_plan(vuln_name: str, severity: str) -> Dict:
        """生成自动化修复计划"""
        vuln_lower = vuln_name.lower()
        
        # 关键词匹配修复模板
        template_key = None
        if any(word in vuln_lower for word in ['sql', 'injection']):
            template_key = 'sql_injection'
        elif any(word in vuln_lower for word in ['xss', 'cross-site']):
            template_key = 'xss'
        elif any(word in vuln_lower for word in ['rce', 'remote code']):
            template_key = 'rce'
        
        if template_key:
            template = AutomatedRemediation.remediation_templates[template_key].copy()
            template['vuln_name'] = vuln_name
            template['severity'] = severity
            return template
        
        # 通用修复建议
        return {
            'title': f'{vuln_name} 修复建议',
            'steps': [
                '参考官方安全公告进行修复',
                '更新到最新安全版本',
                '加强输入验证和过滤',
                '部署适当的安全防护措施'
            ],
            'priority': '高' if severity in ['Critical', 'High'] else '中',
            'vuln_name': vuln_name,
            'severity': severity
        }

# 集成工具函数
def enhance_vulnerability_data(vuln_data: Dict) -> Dict:
    """增强漏洞数据信息"""
    enhanced = vuln_data.copy()
    
    # 添加风险评估
    risk_assessor = RiskAssessment()
    enhanced['risk_score'] = risk_assessor.calculate_risk_score(
        vuln_data.get('severity', 'Medium'),
        vuln_data.get('count', 1)
    )
    enhanced['business_impact'] = risk_assessor.assess_business_impact(vuln_data)
    
    # 添加自动化修复建议
    remediation = AutomatedRemediation.generate_remediation_plan(
        vuln_data.get('vuln_name', ''),
        vuln_data.get('severity', 'Medium')
    )
    enhanced['auto_remediation'] = remediation
    
    return enhanced

# 单例实例
threat_intel = ThreatIntelligence()
risk_assessor = RiskAssessment()
security_dashboard = SecurityDashboard()
auto_remediation = AutomatedRemediation()