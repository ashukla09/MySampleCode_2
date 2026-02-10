"""
Remediation Guide Generator: Create actionable remediation instructions from historical data
Learns from past fixes and generates step-by-step remediation guidance
"""
import logging
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Tuple
from sqlalchemy.orm import Session
from sqlalchemy import and_, func
import json

from db.models import (
    VulnerabilityRecord, HistoricalFix, RemediationLog, 
    VulnerabilityStatus, SolutionType, BlockerRecord
)
from db.session import get_db

logger = logging.getLogger(__name__)


class RemediationGuideGenerator:
    """Generate remediation guides from historical vulnerability fixes"""
    
    def __init__(self):
        self.confidence_threshold = 0.6  # Minimum 60% confidence for recommendations
    
    def generate_remediation_guide(
        self, 
        vulnerability_id: int, 
        db: Session = None
    ) -> Dict:
        """
        Generate comprehensive remediation guide for a vulnerability
        
        Args:
            vulnerability_id: ID of vulnerability
            db: Database session
            
        Returns:
            Dict with remediation guide, steps, confidence, references
        """
        if db is None:
            with get_db() as db_session:
                return self.generate_remediation_guide(vulnerability_id, db_session)
        
        vuln = db.query(VulnerabilityRecord).filter(
            VulnerabilityRecord.id == vulnerability_id
        ).first()
        
        if not vuln:
            return {
                "status": "error",
                "message": f"Vulnerability {vulnerability_id} not found"
            }
        
        # Find similar historical fixes
        similar_fixes = self._find_similar_fixes(vuln, db)
        
        if not similar_fixes:
            return {
                "status": "no_history",
                "vulnerability_id": vulnerability_id,
                "message": "No historical fixes found for similar vulnerabilities",
                "suggestion": "This appears to be a new vulnerability type. Manual remediation team review recommended."
            }
        
        # Generate guidance from similar fixes
        guide = {
            "vulnerability_id": vulnerability_id,
            "servicenow_id": vuln.servicenow_id,
            "qid": vuln.qid,
            "cve": vuln.cve,
            "asset_name": vuln.asset_name,
            "asset_type": vuln.asset_type,
            "severity": vuln.severity,
            "cvss_score": vuln.cvss_base_score,
            
            "similar_vulnerabilities_found": len(similar_fixes),
            "successful_remediations": sum(1 for fix in similar_fixes if fix.success),
            "success_rate": self._calculate_success_rate(similar_fixes),
            "confidence": self._calculate_confidence(similar_fixes),
            
            "remediation_steps": self._generate_steps(vuln, similar_fixes, db),
            "estimated_time_hours": self._estimate_time(similar_fixes),
            "recommended_frequency": self._get_patch_frequency(vuln),
            
            "references": self._generate_references(similar_fixes),
            "warnings": self._generate_warnings(vuln, db),
            "prerequisites": self._get_prerequisites(vuln, similar_fixes),
            
            "recommended_tools": self._recommend_tools(vuln, similar_fixes),
            "validation_steps": self._generate_validation_steps(vuln, similar_fixes),
            
            "generated_at": datetime.utcnow().isoformat(),
            "generated_by": "RemediationGuideGenerator",
            "handoff_ready": True
        }
        
        logger.info(f"✓ Generated remediation guide for vulnerability {vulnerability_id}")
        return guide
    
    def _find_similar_fixes(self, vuln: VulnerabilityRecord, db: Session) -> List[HistoricalFix]:
        """Find historical fixes for similar vulnerabilities"""
        
        # Search by QID (exact match - same vulnerability type)
        similar = db.query(HistoricalFix).filter(
            HistoricalFix.qid == vuln.qid
        ).all()
        
        if similar:
            return sorted(similar, key=lambda x: x.created_at, reverse=True)[:10]
        
        # Fallback: search by CVE
        if vuln.cve:
            similar = db.query(HistoricalFix).filter(
                HistoricalFix.cve == vuln.cve
            ).all()
            
            if similar:
                return sorted(similar, key=lambda x: x.created_at, reverse=True)[:10]
        
        # Fallback: search by asset type + OS
        if vuln.asset_type and vuln.os_platform:
            similar = db.query(HistoricalFix).filter(
                and_(
                    HistoricalFix.asset_type == vuln.asset_type,
                    HistoricalFix.os_platform == vuln.os_platform
                )
            ).all()
            
            if similar:
                return sorted(similar, key=lambda x: x.created_at, reverse=True)[:10]
        
        return []
    
    def _calculate_success_rate(self, fixes: List[HistoricalFix]) -> float:
        """Calculate success rate of similar fixes"""
        if not fixes:
            return 0.0
        successful = sum(1 for fix in fixes if fix.success)
        return successful / len(fixes)
    
    def _calculate_confidence(self, fixes: List[HistoricalFix]) -> float:
        """
        Calculate confidence score (0-1)
        Based on: success rate, number of samples, recency
        """
        if not fixes:
            return 0.0
        
        success_rate = self._calculate_success_rate(fixes)
        sample_factor = min(len(fixes) / 10, 1.0)  # More samples = higher confidence
        
        # Recency factor (recent fixes = more confident)
        most_recent = max(fix.created_at for fix in fixes)
        age_days = (datetime.utcnow() - most_recent).days
        recency_factor = max(0.7, 1.0 - (age_days / 365))  # Min 70% confidence for old fixes
        
        confidence = success_rate * sample_factor * recency_factor
        return round(confidence, 2)
    
    def _generate_steps(self, vuln: VulnerabilityRecord, fixes: List[HistoricalFix], db: Session) -> List[Dict]:
        """Generate step-by-step remediation instructions"""
        
        steps = []
        
        # Determine solution type from historical fixes
        solution_types = {}
        for fix in fixes:
            if fix.solution_type:
                solution_types[fix.solution_type] = solution_types.get(fix.solution_type, 0) + 1
        
        most_common_solution = max(solution_types, key=solution_types.get) if solution_types else SolutionType.PATCH
        
        # Generate steps based on solution type
        if most_common_solution == SolutionType.PATCH:
            steps = self._generate_patch_steps(vuln, fixes)
        elif most_common_solution == SolutionType.CONFIG_CHANGE:
            steps = self._generate_config_steps(vuln, fixes)
        elif most_common_solution == SolutionType.UPGRADE:
            steps = self._generate_upgrade_steps(vuln, fixes)
        elif most_common_solution == SolutionType.COMPENSATING_CONTROL:
            steps = self._generate_control_steps(vuln, fixes)
        else:
            steps = self._generate_generic_steps(vuln, fixes)
        
        return steps
    
    def _generate_patch_steps(self, vuln: VulnerabilityRecord, fixes: List[HistoricalFix]) -> List[Dict]:
        """Generate patch application steps"""
        return [
            {
                "step": 1,
                "title": "Pre-Remediation Assessment",
                "description": "Verify current patch level and system health",
                "actions": [
                    f"Log into {vuln.asset_name}",
                    "Check current OS version",
                    "Document baseline metrics (performance, disk space)",
                    "Verify change management approval",
                    "Ensure backup exists"
                ],
                "duration_minutes": 15,
                "risk": "low"
            },
            {
                "step": 2,
                "title": "Download Patch",
                "description": "Obtain patch from official source",
                "actions": [
                    f"Visit vendor security bulletin for {vuln.cve or vuln.qid}",
                    f"Download patch for {vuln.os_platform}",
                    "Verify patch hash/signature",
                    "Copy to intermediate server" if vuln.asset_type == "VM" else "Copy to local storage"
                ],
                "duration_minutes": 10,
                "risk": "low"
            },
            {
                "step": 3,
                "title": "System Preparation",
                "description": "Prepare system for patching",
                "actions": [
                    "Stop dependent applications",
                    "Disable automated tasks/services",
                    "Enable maintenance mode" if vuln.asset_type == "app" else "Skip",
                    "Take system snapshot"
                ],
                "duration_minutes": 20,
                "risk": "medium"
            },
            {
                "step": 4,
                "title": "Apply Patch",
                "description": "Execute patch installation",
                "actions": [
                    "Run patch installer with administrative privileges",
                    "Follow vendor-specific installation prompts",
                    "Accept reboot if required",
                    "Monitor installation progress"
                ],
                "duration_minutes": 30,
                "risk": "medium"
            },
            {
                "step": 5,
                "title": "Post-Remediation Validation",
                "description": "Verify patch was applied successfully",
                "actions": [
                    "Verify patch is installed (Run: systeminfo | findstr /C:KB)",
                    "Check system stability",
                    "Verify no critical errors in event logs",
                    "Test application functionality"
                ],
                "duration_minutes": 20,
                "risk": "low"
            }
        ]
    
    def _generate_config_steps(self, vuln: VulnerabilityRecord, fixes: List[HistoricalFix]) -> List[Dict]:
        """Generate configuration change steps"""
        return [
            {
                "step": 1,
                "title": "Understand Configuration Issue",
                "description": "Analyze what configuration needs to change",
                "actions": [
                    f"Review {vuln.vulnerability_category} documentation",
                    "Identify current misconfigurations",
                    "Document baseline settings",
                    "Check compliance requirements"
                ],
                "duration_minutes": 20,
                "risk": "low"
            },
            {
                "step": 2,
                "title": "Plan Configuration Changes",
                "description": "Create detailed change plan",
                "actions": [
                    "Create rollback procedure",
                    "Document all changes",
                    "Identify affected services",
                    "Schedule maintenance window"
                ],
                "duration_minutes": 25,
                "risk": "low"
            },
            {
                "step": 3,
                "title": "Apply Configuration",
                "description": "Make configuration changes",
                "actions": [
                    "Backup current configuration",
                    "Apply recommended settings",
                    "Disable unsafe defaults",
                    "Enable security features"
                ],
                "duration_minutes": 30,
                "risk": "medium"
            },
            {
                "step": 4,
                "title": "Validate Changes",
                "description": "Verify configuration is correct",
                "actions": [
                    "Run security compliance check",
                    "Test service functionality",
                    "Monitor for errors",
                    "Verify in logs that setting took effect"
                ],
                "duration_minutes": 20,
                "risk": "low"
            }
        ]
    
    def _generate_upgrade_steps(self, vuln: VulnerabilityRecord, fixes: List[HistoricalFix]) -> List[Dict]:
        """Generate software upgrade steps"""
        return [
            {
                "step": 1,
                "title": "Pre-Upgrade Preparation",
                "description": "Prepare for software upgrade",
                "actions": [
                    "Review upgrade notes and breaking changes",
                    "Back up all configuration and data",
                    "Test upgrade in non-production first",
                    "Plan rollback strategy"
                ],
                "duration_minutes": 30,
                "risk": "low"
            },
            {
                "step": 2,
                "title": "Download Upgraded Version",
                "description": "Obtain new software version",
                "actions": [
                    "Download from official vendor",
                    "Verify integrity and signatures",
                    "Review release notes for your platform"
                ],
                "duration_minutes": 15,
                "risk": "low"
            },
            {
                "step": 3,
                "title": "Execute Upgrade",
                "description": "Run upgrade procedure",
                "actions": [
                    "Stop affected services",
                    "Run upgrade installation",
                    "Migrate data/configuration if needed"
                ],
                "duration_minutes": 45,
                "risk": "high"
            },
            {
                "step": 4,
                "title": "Post-Upgrade Verification",
                "description": "Confirm upgrade success",
                "actions": [
                    "Verify version upgraded correctly",
                    "Run full functionality test",
                    "Check for security vulnerabilities in new version",
                    "Monitor performance"
                ],
                "duration_minutes": 30,
                "risk": "medium"
            }
        ]
    
    def _generate_control_steps(self, vuln: VulnerabilityRecord, fixes: List[HistoricalFix]) -> List[Dict]:
        """Generate compensating control steps"""
        return [
            {
                "step": 1,
                "title": "Analyze Risk",
                "description": "Understand the vulnerability and risk",
                "actions": [
                    "Document why permanent fix is not available",
                    "Assess current risk level",
                    "Identify exposure window"
                ],
                "duration_minutes": 20,
                "risk": "low"
            },
            {
                "step": 2,
                "title": "Design Compensating Control",
                "description": "Plan how to mitigate the risk",
                "actions": [
                    "Implement firewall rules",
                    "Enable enhanced monitoring",
                    "Restrict access to vulnerable function",
                    "Document control effectiveness"
                ],
                "duration_minutes": 30,
                "risk": "medium"
            },
            {
                "step": 3,
                "title": "Deploy Control",
                "description": "Implement the compensating control",
                "actions": [
                    "Configure firewall/network rules",
                    "Enable monitoring/alerts",
                    "Test effectiveness",
                    "Document in change management"
                ],
                "duration_minutes": 25,
                "risk": "medium"
            },
            {
                "step": 4,
                "title": "Monitor and Review",
                "description": "Ongoing monitoring of control",
                "actions": [
                    "Monitor for bypass attempts",
                    "Regular review of control effectiveness",
                    "Plan for permanent fix",
                    "Escalate if control bypassed"
                ],
                "duration_minutes": 15,
                "risk": "low"
            }
        ]
    
    def _generate_generic_steps(self, vuln: VulnerabilityRecord, fixes: List[HistoricalFix]) -> List[Dict]:
        """Generate generic remediation steps"""
        return [
            {
                "step": 1,
                "title": "Initial Assessment",
                "description": "Assess the vulnerability",
                "actions": ["Analyze vulnerability details", "Review historical fixes", "Plan approach"],
                "duration_minutes": 20,
                "risk": "low"
            },
            {
                "step": 2,
                "title": "Execute Remediation",
                "description": "Apply fix based on historical approach",
                "actions": [f"Follow vendor guidance for {vuln.cve or vuln.qid}", "Apply fix", "Monitor progress"],
                "duration_minutes": 45,
                "risk": "medium"
            },
            {
                "step": 3,
                "title": "Validate Solution",
                "description": "Verify vulnerability is fixed",
                "actions": ["Run vulnerability scan", "Confirm remediation", "Document results"],
                "duration_minutes": 30,
                "risk": "low"
            }
        ]
    
    def _estimate_time(self, fixes: List[HistoricalFix]) -> float:
        """Estimate remediation time based on historical data"""
        if not fixes:
            return 2.0  # Default 2 hours
        
        times = [f.time_to_fix_hours for f in fixes if f.time_to_fix_hours]
        if times:
            avg_time = sum(times) / len(times)
            return round(avg_time, 1)
        
        return 2.0
    
    def _get_patch_frequency(self, vuln: VulnerabilityRecord) -> str:
        """Recommend patch frequency"""
        if vuln.cvss_base_score and vuln.cvss_base_score >= 9:
            return "Immediate (within 24 hours)"
        elif vuln.cvss_base_score and vuln.cvss_base_score >= 7:
            return "Urgent (within 7 days)"
        elif vuln.cvss_base_score and vuln.cvss_base_score >= 5:
            return "High Priority (within 30 days)"
        else:
            return "Standard (within 90 days)"
    
    def _generate_references(self, fixes: List[HistoricalFix]) -> List[Dict]:
        """Generate references to historical fixes"""
        references = []
        for fix in fixes[:5]:  # Top 5 most recent fixes
            references.append({
                "id": fix.id,
                "qid": fix.qid,
                "cve": fix.cve,
                "solution_type": fix.solution_type.value if fix.solution_type else "unknown",
                "time_to_fix_hours": fix.time_to_fix_hours,
                "success": fix.success,
                "applied_date": fix.created_at.isoformat() if fix.created_at else None,
                "details": fix.fix_details[:200] + "..." if fix.fix_details and len(fix.fix_details) > 200 else fix.fix_details
            })
        return references
    
    def _generate_warnings(self, vuln: VulnerabilityRecord, db: Session) -> List[str]:
        """Generate warnings for remediation team"""
        warnings = []
        
        # Check for blockers
        blockers = db.query(BlockerRecord).filter(
            BlockerRecord.vulnerability_id == vuln.id,
            BlockerRecord.resolved == False
        ).all()
        
        if blockers:
            for blocker in blockers:
                warnings.append(f"⚠️ Blocker detected: {blocker.blocker_type.value} - {blocker.blocker_details}")
        
        # Check criticality
        if vuln.asset_criticality == "Critical":
            warnings.append("⚠️ Asset is marked as CRITICAL - Implement during maintenance window")
        
        if vuln.environment == "Production":
            warnings.append("⚠️ Production environment - Ensure sufficient testing before deployment")
        
        if vuln.cvss_base_score and vuln.cvss_base_score >= 9:
            warnings.append("⚠️ CVSS Score 9+ - Critical severity, expedited remediation recommended")
        
        return warnings
    
    def _get_prerequisites(self, vuln: VulnerabilityRecord, fixes: List[HistoricalFix]) -> List[str]:
        """Get prerequisites for remediation"""
        prerequisites = [
            "Administrative/root access to the asset",
            "Approved change ticket in IT system",
            "Backup of current state (snapshot or backup)",
            "Planned maintenance window",
            "Communication with asset owner"
        ]
        
        if vuln.asset_type == "Database":
            prerequisites.extend([
                "Database backup performed",
                "Query workload assessment",
                "Rollback plan prepared"
            ])
        
        if vuln.environment == "Production":
            prerequisites.extend([
                "Incident management team on standby",
                "Rollback team identified",
                "Production support team notified"
            ])
        
        return prerequisites
    
    def _recommend_tools(self, vuln: VulnerabilityRecord, fixes: List[HistoricalFix]) -> List[Dict]:
        """Recommend tools for remediation"""
        tools = []
        
        if "Windows" in (vuln.os_platform or ""):
            tools.extend([
                {"name": "Windows Update", "purpose": "For system patches"},
                {"name": "PowerShell", "purpose": "For configuration management"},
                {"name": "Group Policy Editor", "purpose": "For security settings"}
            ])
        else:
            tools.extend([
                {"name": "Package Manager (yum/apt)", "purpose": "For package updates"},
                {"name": "SSH", "purpose": "For remote access"},
                {"name": "sudo", "purpose": "For privilege escalation"}
            ])
        
        tools.extend([
            {"name": "Vulnerability Scanner (Qualys/Nessus)", "purpose": "Post-remediation validation"},
            {"name": "Change Management Tool", "purpose": "Track changes"},
            {"name": "Monitoring Tool", "purpose": "Monitor during remediation"}
        ])
        
        return tools
    
    def _generate_validation_steps(self, vuln: VulnerabilityRecord, fixes: List[HistoricalFix]) -> List[str]:
        """Generate validation/testing steps"""
        return [
            "Run vulnerability scanner to verify remediation",
            "Confirm vulnerability is no longer detected",
            "Verify system/application functionality intact",
            "Check performance metrics (CPU, memory, disk I/O)",
            "Review system logs for errors",
            "Validate security controls still in place",
            "Document remediation completion time",
            "Update tracking system with remediation status"
        ]
    
    def create_handoff_document(self, guide: Dict) -> Dict:
        """Create handoff document for Remediation Team"""
        
        if guide.get("status") in ["error", "no_history"]:
            return guide
        
        handoff = {
            "type": "REMEDIATION HANDOFF",
            "priority": self._get_priority(guide),
            "escalation_level": self._get_escalation_level(guide),
            
            "vulnerability_summary": {
                "id": guide["vulnerability_id"],
                "servicenow_id": guide["servicenow_id"],
                "qid": guide["qid"],
                "cve": guide["cve"],
                "severity": guide["severity"],
                "cvss_score": guide["cvss_score"]
            },
            
            "asset_details": {
                "name": guide["asset_name"],
                "type": guide["asset_type"]
            },
            
            "remediation_data": {
                "confidence": guide["confidence"],
                "success_rate": guide["success_rate"],
                "similar_fixes": guide["similar_vulnerabilities_found"],
                "estimated_time_hours": guide["estimated_time_hours"],
                "recommended_frequency": guide["recommended_frequency"]
            },
            
            "action_items": guide["remediation_steps"],
            "prerequisites": guide["prerequisites"],
            "warnings": guide["warnings"],
            "tools": guide["recommended_tools"],
            "validation": guide["validation_steps"],
            
            "references": guide["references"],
            "generated_at": guide["generated_at"],
            "handoff_status": "READY_FOR_TEAM",
            "assigned_to": "Remediation Team"
        }
        
        logger.info(f"✓ Created handoff document for remediation team")
        return handoff
    
    def _get_priority(self, guide: Dict) -> str:
        """Determine priority level"""
        if guide.get("cvss_score", 0) >= 9:
            return "CRITICAL"
        elif guide.get("cvss_score", 0) >= 7:
            return "HIGH"
        elif guide.get("cvss_score", 0) >= 5:
            return "MEDIUM"
        else:
            return "LOW"
    
    def _get_escalation_level(self, guide: Dict) -> str:
        """Determine if escalation needed"""
        if guide.get("confidence", 0) < 0.5:
            return "ESCALATE_TO_SENIOR"
        elif guide.get("warnings", []):
            return "ESCALATE_TO_MANAGER"
        else:
            return "STANDARD"
