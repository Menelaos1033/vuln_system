import requests
import json
import sqlite3
from typing import Dict, List, Optional

class AISecurityAssistant:
    def __init__(self, api_key: str = None, base_url: str = "https://api.openai.com/v1"):
        self.api_key = api_key
        self.base_url = base_url
        
    def analyze_vulnerability(self, vuln_name: str, description: str) -> Dict:
        """使用大模型分析漏洞信息"""
        prompt = f"""
作为网络安全专家，请分析以下漏洞：
漏洞名称：{vuln_name}
描述：{description}

请提供：
1. 风险评估（Critical/High/Medium/Low/Info）
2. 可能的影响范围
3. 详细的修复建议
4. 相关的CVE编号（如果有）
5. CVSS评分估算

请以JSON格式返回：
{{
  "risk_assessment": "",
  "impact_scope": "",
  "fix_suggestions": "",
  "related_cves": [],
  "cvss_score": 0.0,
  "confidence": 0.8
}}
"""
        
        try:
            # 这里使用模拟响应，实际应调用大模型API
            return self._mock_ai_response(vuln_name, description)
        except Exception as e:
            return self._fallback_response(vuln_name, description)
    
    def _mock_ai_response(self, vuln_name: str, description: str) -> Dict:
        """模拟AI响应（开发测试用）"""
        # 基于漏洞名称的关键词匹配
        vuln_lower = vuln_name.lower()
        
        if any(word in vuln_lower for word in ['sql', 'injection']):
            return {
                "risk_assessment": "High",
                "impact_scope": "数据库信息泄露，可能导致数据被窃取或篡改",
                "fix_suggestions": "使用参数化查询，对用户输入进行严格验证和过滤，启用WAF防护",
                "related_cves": ["CVE-2023-1234", "CVE-2022-5678"],
                "cvss_score": 8.5,
                "confidence": 0.9
            }
        elif any(word in vuln_lower for word in ['xss', 'cross-site']):
            return {
                "risk_assessment": "Medium",
                "impact_scope": "用户会话劫持，可能窃取用户cookie或执行恶意操作",
                "fix_suggestions": "对输出进行HTML编码，设置Content-Security-Policy头，使用XSS防护库",
                "related_cves": ["CVE-2023-4321"],
                "cvss_score": 6.8,
                "confidence": 0.85
            }
        elif any(word in vuln_lower for word in ['rce', 'remote code']):
            return {
                "risk_assessment": "Critical",
                "impact_scope": "服务器完全被控制，可执行任意代码",
                "fix_suggestions": "立即更新到最新版本，限制执行权限，加强输入验证",
                "related_cves": ["CVE-2023-9999"],
                "cvss_score": 9.8,
                "confidence": 0.95
            }
        else:
            return self._fallback_response(vuln_name, description)
    
    def _fallback_response(self, vuln_name: str, description: str) -> Dict:
        """备用响应"""
        return {
            "risk_assessment": "Medium",
            "impact_scope": "需要进一步分析确定具体影响范围",
            "fix_suggestions": "建议参考官方文档进行修复，加强安全配置",
            "related_cves": [],
            "cvss_score": 5.0,
            "confidence": 0.5
        }
    
    def generate_fix_plan(self, vuln_data: List[Dict]) -> str:
        """生成整体修复计划"""
        critical_vulns = [v for v in vuln_data if v.get('severity') == 'Critical']
        high_vulns = [v for v in vuln_data if v.get('severity') == 'High']
        
        plan = "漏洞修复优先级计划：\n\n"
        
        if critical_vulns:
            plan += "🔥 紧急处理（Critical级别）：\n"
            for vuln in critical_vulns:
                plan += f"- {vuln['vuln_name']} (出现{vuln['count']}次)\n"
            plan += "\n"
        
        if high_vulns:
            plan += "⚠️ 高优先级（High级别）：\n"
            for vuln in high_vulns:
                plan += f"- {vuln['vuln_name']} (出现{vuln['count']}次)\n"
            plan += "\n"
        
        plan += "建议修复顺序：\n"
        plan += "1. 立即处理Critical级别漏洞\n"
        plan += "2. 24小时内处理High级别漏洞\n"
        plan += "3. 一周内处理Medium级别漏洞\n"
        plan += "4. 定期处理Low和Info级别漏洞\n"
        
        return plan

# 数据库操作类
class VulnerabilityDBAI:
    def __init__(self, db_path: str = 'database.db'):
        self.db_path = db_path
    
    def get_vulnerability_for_analysis(self, vuln_name: str) -> Optional[Dict]:
        """获取漏洞详细信息用于AI分析"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT vuln_name, severity, description, solution, COUNT(*) as count
            FROM vuln 
            WHERE vuln_name = ?
            GROUP BY vuln_name, severity
        """, (vuln_name,))
        
        row = cursor.fetchone()
        conn.close()
        
        if row:
            return dict(row)
        return None
    
    def save_ai_analysis(self, vuln_name: str, analysis_result: Dict):
        """保存AI分析结果到数据库"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # 创建AI分析结果表（如果不存在）
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS vuln_ai_analysis (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                vuln_name TEXT UNIQUE,
                ai_risk_assessment TEXT,
                ai_impact_scope TEXT,
                ai_fix_suggestions TEXT,
                related_cves TEXT,
                cvss_score REAL,
                confidence REAL,
                analysis_time TEXT
            )
        """)
        
        # 插入或更新分析结果
        cursor.execute("""
            INSERT OR REPLACE INTO vuln_ai_analysis 
            (vuln_name, ai_risk_assessment, ai_impact_scope, ai_fix_suggestions, 
             related_cves, cvss_score, confidence, analysis_time)
            VALUES (?, ?, ?, ?, ?, ?, ?, datetime('now'))
        """, (
            vuln_name,
            analysis_result.get('risk_assessment'),
            analysis_result.get('impact_scope'),
            analysis_result.get('fix_suggestions'),
            json.dumps(analysis_result.get('related_cves', [])),
            analysis_result.get('cvss_score', 0.0),
            analysis_result.get('confidence', 0.5)
        ))
        
        conn.commit()
        conn.close()

# 单例实例
ai_assistant = AISecurityAssistant()
vuln_db_ai = VulnerabilityDBAI()