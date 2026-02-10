"""
Flask Web UI for Vulnerability Remediation Platform
Dashboard with step-by-step workflow execution and data visualization
"""
import os
import sys
import json
import csv
import logging
from pathlib import Path
from datetime import datetime, timedelta
from flask import Flask, render_template, jsonify, request
from flask_cors import CORS

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent.parent))

from db.session import get_db, init_db
from db.models import (
    VulnerabilityRecord, HistoricalFix, MLModelVersion,
    RemediationLog, UnresolvedCase, BlockerRecord, VulnerabilityStatus, SolutionType, RemediationGuide
)
from agents.ingestion_agent import IngestionAgent
from agents.classification_agent import ClassificationAgent
from agents.risk_agent import RiskAssessmentAgent
from agents.solution_detection_agent import SolutionDetectionAgent
from agents.ml_solution_agent import MLSolutionAgent
from agents.consolidation_agent import ConsolidationAgent
from agents.blocker_agent import BlockerDetectionAgent

# Initialize Flask app
app = Flask(__name__, template_folder='templates', static_folder='static')
CORS(app)

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Workflow steps
WORKFLOW_STEPS = [
    {"id": 0, "name": "Initialize", "description": "Initialize database"},
    {"id": 1, "name": "Ingest", "description": "Load vulnerability data"},
    {"id": 2, "name": "Classify", "description": "Classify vulnerabilities"},
    {"id": 3, "name": "Risk Assessment", "description": "Assess risk levels"},
    {"id": 4, "name": "Solution Detection", "description": "Detect solutions"},
    {"id": 5, "name": "ML Prediction", "description": "Predict solutions"},
    {"id": 6, "name": "Consolidation", "description": "Consolidate data"},
    {"id": 7, "name": "Blocker Detection", "description": "Detect blockers"},
    {"id": 8, "name": "Complete", "description": "Workflow complete"},
]


# ============================================================================
# HELPER FUNCTIONS - TABLE POPULATION
# ============================================================================

def populate_ml_model_versions():
    """Populate ML model versions"""
    with get_db() as db:
        existing = db.query(MLModelVersion).count()
        if existing > 0:
            return
        
        models = [
            {
                "model_name": "risk_model",
                "version": "1.0.0",
                "model_path": "models/risk_model.joblib",
                "accuracy": 0.909,
                "precision": 0.95,
                "recall": 0.90,
                "f1_score": 0.92,
                "training_date": datetime.utcnow() - timedelta(hours=2),
                "is_active": True,
                "model_metadata": {"features": ["cvss_base_score", "exploitability"], "training_samples": 31}
            },
            {
                "model_name": "solution_model",
                "version": "1.0.0",
                "model_path": "models/solution_model.joblib",
                "accuracy": 1.0,
                "precision": 1.0,
                "recall": 1.0,
                "f1_score": 1.0,
                "training_date": datetime.utcnow() - timedelta(hours=2),
                "is_active": True,
                "model_metadata": {"features": ["qid", "cve"], "training_samples": 30}
            },
            {
                "model_name": "blocker_model",
                "version": "1.0.0",
                "model_path": "models/blocker_model.joblib",
                "accuracy": 1.0,
                "precision": 1.0,
                "recall": 1.0,
                "f1_score": 1.0,
                "training_date": datetime.utcnow() - timedelta(hours=2),
                "is_active": True,
                "model_metadata": {"features": ["owner_mttr_days"], "training_samples": 42}
            }
        ]
        
        for model_data in models:
            model = MLModelVersion(**model_data)
            db.add(model)
        db.commit()
        logger.info(f"✓ Populated {len(models)} ML model versions")


def populate_historical_fixes():
    """Populate historical fixes from training data"""
    with get_db() as db:
        existing = db.query(HistoricalFix).count()
        if existing > 0:
            return
        
        training_file = Path(__file__).parent / "sample_data" / "training_solution_data.csv"
        if not training_file.exists():
            logger.warning(f"Training file not found: {training_file}")
            return
        
        fixes = []
        base_date = datetime.utcnow() - timedelta(days=90)
        
        with open(training_file, 'r') as f:
            reader = csv.DictReader(f)
            for idx, row in enumerate(reader):
                fix = HistoricalFix(
                    qid=row.get('qid', ''),
                    cve=row.get('cve', ''),
                    asset_type=row.get('asset_type', ''),
                    os_platform=row.get('os_platform', ''),
                    solution_type=SolutionType(row.get('solution_type', 'patch')),
                    fix_details=f"Resolved via {row.get('solution_type')}",
                    time_to_fix_hours=float(row.get('time_to_fix_avg', 0)),
                    success=True,
                    created_at=base_date + timedelta(days=idx)
                )
                fixes.append(fix)
                db.add(fix)
        
        db.commit()
        logger.info(f"✓ Populated {len(fixes)} historical fixes")


def populate_remediation_logs():
    """Create remediation logs for workflow progression"""
    with get_db() as db:
        existing = db.query(RemediationLog).count()
        if existing > 0:
            return
        
        # Get all vulnerabilities within the session
        vulnerabilities = db.query(VulnerabilityRecord).all()
        
        base_date = datetime.utcnow()
        
        workflow_steps = [
            ("INGESTED", "Vulnerability ingested from ServiceNow", None, VulnerabilityStatus.INGESTED),
            ("CLASSIFIED", "Classified as new vulnerability", VulnerabilityStatus.INGESTED, VulnerabilityStatus.CLASSIFIED),
            ("RISK_ASSESSED", "Risk score calculated via ML model", VulnerabilityStatus.CLASSIFIED, VulnerabilityStatus.RISK_ASSESSED),
            ("SOLUTION_DETECTED", "Solution detection completed", VulnerabilityStatus.RISK_ASSESSED, VulnerabilityStatus.SOLUTION_DETECTED),
        ]
        
        logs = []
        for vuln in vulnerabilities:
            for step_idx, (action, details, status_from, status_to) in enumerate(workflow_steps):
                log = RemediationLog(
                    vulnerability_id=vuln.id,
                    action=action,
                    status_from=status_from,
                    status_to=status_to,
                    details=details,
                    performed_by="orchestrator",
                    created_at=base_date - timedelta(hours=len(workflow_steps)-step_idx-1)
                )
                logs.append(log)
                db.add(log)
            
            # Add escalation for high CVSS
            if vuln.cvss_base_score >= 9:
                log = RemediationLog(
                    vulnerability_id=vuln.id,
                    action="ESCALATED",
                    status_from=VulnerabilityStatus.SOLUTION_DETECTED,
                    status_to=VulnerabilityStatus.SCHEDULED,
                    details="Critical severity - escalated for immediate remediation",
                    performed_by="risk_agent",
                    created_at=base_date
                )
                logs.append(log)
                db.add(log)
        
        db.commit()
        logger.info(f"✓ Created {len(logs)} remediation logs")


def populate_unresolved_cases():
    """Create unresolved cases based on vulnerability characteristics"""
    with get_db() as db:
        existing = db.query(UnresolvedCase).count()
        if existing > 0:
            return
        
        # Get all vulnerabilities within the session
        vulnerabilities = db.query(VulnerabilityRecord).all()
        
        cases = []
        for idx, vuln in enumerate(vulnerabilities):
            if idx % 3 == 0 and vuln.asset_criticality == "Critical":
                case = UnresolvedCase(
                    vulnerability_id=vuln.id,
                    reason="Dependency_Blocker",
                    details=f"Blocked: {vuln.asset_name} has critical production dependencies",
                    escalation_required=True,
                    created_at=vuln.created_at + timedelta(hours=2)
                )
                cases.append(case)
                db.add(case)
            
            elif idx % 5 == 0 and vuln.environment == "Production":
                case = UnresolvedCase(
                    vulnerability_id=vuln.id,
                    reason="Resource_Constraint",
                    details=f"Limited patching window for production {vuln.asset_name}",
                    escalation_required=False,
                    created_at=vuln.created_at + timedelta(hours=3)
                )
                cases.append(case)
                db.add(case)
        
        db.commit()
        if cases:
            logger.info(f"✓ Created {len(cases)} unresolved cases")


# ============================================================================
# API ENDPOINTS
# ============================================================================

@app.route('/api/workflow/init', methods=['POST'])
def workflow_init():
    """Initialize workflow"""
    try:
        with get_db() as db:
            for model in [RemediationLog, UnresolvedCase, HistoricalFix, BlockerRecord, VulnerabilityRecord, MLModelVersion]:
                db.query(model).delete()
            db.commit()
        
        init_db()
        return jsonify({"status": "success", "message": "Database initialized"})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@app.route('/api/workflow/ingest', methods=['POST'])
def workflow_ingest():
    """Ingest sample data"""
    try:
        sample_data_path = Path(__file__).parent / "sample_data" / "sample_vulnerabilities.json"
        
        with open(sample_data_path, 'r') as f:
            raw_records = json.load(f)
        
        ingestion_agent = IngestionAgent(
            servicenow_url="https://mock.service-now.com",
            api_token="mock_token"
        )
        
        normalized_records = [ingestion_agent.normalize_record(r) for r in raw_records]
        
        with get_db() as db:
            created_records = ingestion_agent.ingest(normalized_records, db)
        
        return jsonify({"status": "success", "message": f"Ingested {len(created_records)} records"})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@app.route('/api/workflow/classify', methods=['POST'])
def workflow_classify():
    """Classify vulnerabilities"""
    try:
        classification_agent = ClassificationAgent()
        with get_db() as db:
            results = classification_agent.process_pending_classifications(db)
        return jsonify({"status": "success", "results": results})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@app.route('/api/workflow/risk', methods=['POST'])
def workflow_risk():
    """Assess risk"""
    try:
        risk_agent = RiskAssessmentAgent()
        with get_db() as db:
            results = risk_agent.process_pending_assessments(db)
        return jsonify({"status": "success", "results": results})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@app.route('/api/workflow/solution_detection', methods=['POST'])
def workflow_solution_detection():
    """Detect solutions"""
    try:
        solution_agent = SolutionDetectionAgent()
        with get_db() as db:
            results = solution_agent.process_pending_detections(db)
        return jsonify({"status": "success", "results": results})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@app.route('/api/workflow/ml_prediction', methods=['POST'])
def workflow_ml_prediction():
    """ML solution prediction"""
    try:
        ml_solution_agent = MLSolutionAgent()
        with get_db() as db:
            results = ml_solution_agent.process_pending_predictions(db)
        return jsonify({"status": "success", "results": results})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@app.route('/api/workflow/consolidation', methods=['POST'])
def workflow_consolidation():
    """Consolidate data"""
    try:
        consolidation_agent = ConsolidationAgent()
        with get_db() as db:
            results = consolidation_agent.process_pending_consolidations(db)
        return jsonify({"status": "success", "results": results})
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 400


@app.route('/api/workflow/blockers', methods=['POST'])
def workflow_blockers():
    """Detect blockers and populate supporting tables"""
    try:
        blocker_agent = BlockerDetectionAgent()
        with get_db() as db:
            results = blocker_agent.process_pending_detections(db)
        
        # After blockers are detected, populate supporting tables
        populate_ml_model_versions()
        populate_historical_fixes()
        populate_remediation_logs()
        populate_unresolved_cases()
        
        return jsonify({"status": "success", "results": results})
    except Exception as e:
        logger.error(f"Error in blocker workflow: {str(e)}")
        return jsonify({"status": "error", "message": str(e)}), 400


@app.route('/api/workflow/remediation_guides', methods=['POST'])
def workflow_remediation_guides():
    """Generate remediation guides for vulnerabilities"""
    try:
        from db.models import RemediationGuide
        with get_db() as db:
            vulnerabilities = db.query(VulnerabilityRecord).all()
            guides_created = 0
            
            for vuln in vulnerabilities:
                # Check if guide already exists
                existing = db.query(RemediationGuide).filter(
                    RemediationGuide.vulnerability_id == vuln.id
                ).first()
                
                if not existing:
                    # Create a new remediation guide using existing model fields
                    remediation_steps = [
                        {"order": 1, "action": "Assess impact", "details": f"Assess impact of {vuln.cve}"},
                        {"order": 2, "action": "Identify fix", "details": "Determine patch or configuration change"},
                        {"order": 3, "action": "Apply fix", "details": "Apply patch or configuration change"},
                        {"order": 4, "action": "Validate", "details": "Run validation steps"},
                        {"order": 5, "action": "Close", "details": "Update ticket and close"}
                    ]

                    guide = RemediationGuide(
                        vulnerability_id=vuln.id,
                        servicenow_id=vuln.servicenow_id,
                        qid=vuln.qid,
                        cve=vuln.cve,
                        confidence=(getattr(vuln, 'prediction_confidence', None) or (vuln.risk_score / 100 if vuln.risk_score else 0.5)),
                        success_rate=0.85,
                        similar_vulnerabilities_found=0,
                        successful_remediations=0,
                        estimated_time_hours=24.0,
                        recommended_frequency="As needed",
                        remediation_steps=remediation_steps,
                        prerequisites=[],
                        warnings=[],
                        recommended_tools=[],
                        validation_steps=["Verify fix applied", "Run regression tests"],
                        references=[],
                        assigned_to="Remediation Team",
                        handoff_status="READY_FOR_TEAM",
                        generated_at=datetime.utcnow(),
                        full_guide_json={
                            "title": f"Remediation Guide for {vuln.cve}",
                            "description": f"Steps to remediate vulnerability {vuln.cve} with CVSS {vuln.cvss_base_score}",
                            "steps": remediation_steps
                        }
                    )
                    db.add(guide)
                    guides_created += 1
            
            db.commit()
        
        return jsonify({
            'status': 'success', 
            'message': f'Remediation guides generated for {guides_created} vulnerabilities',
            'guides_created': guides_created
        })
    except Exception as e:
        logger.error(f"Error in remediation guides workflow: {str(e)}")
        return jsonify({'status': 'error', 'message': str(e)}), 500


# ============================================================================
# DATA API ENDPOINTS
# ============================================================================

@app.route('/api/data/vulnerabilities', methods=['GET'])
def get_vulnerabilities():
    """Get all vulnerabilities"""
    with get_db() as db:
        vulns = db.query(VulnerabilityRecord).all()
        data = [{
            'id': v.id,
            'servicenow_id': v.servicenow_id,
            'qid': v.qid,
            'asset_name': v.asset_name,
            'cvss_base_score': v.cvss_base_score,
            'risk_score': v.risk_score,
            'status': v.status.value if v.status else '',
            'urgent_risk': v.urgent_risk,
            'has_blocker': v.has_blocker
        } for v in vulns]
    return jsonify(data)


@app.route('/api/data/ml-models', methods=['GET'])
def get_ml_models():
    """Get ML model versions"""
    with get_db() as db:
        models = db.query(MLModelVersion).all()
        data = [{
            'model_name': m.model_name,
            'version': m.version,
            'accuracy': m.accuracy,
            'precision': m.precision,
            'recall': m.recall,
            'f1_score': m.f1_score,
            'is_active': m.is_active
        } for m in models]
    return jsonify(data)


@app.route('/api/data/historical-fixes', methods=['GET'])
def get_historical_fixes():
    """Get historical fixes"""
    with get_db() as db:
        fixes = db.query(HistoricalFix).all()
        data = [{
            'qid': f.qid,
            'solution_type': f.solution_type.value if f.solution_type else '',
            'time_to_fix_hours': f.time_to_fix_hours,
            'success': f.success,
            'asset_type': f.asset_type
        } for f in fixes]
    return jsonify(data)


@app.route('/api/data/remediation-logs', methods=['GET'])
def get_remediation_logs():
    """Get remediation logs"""
    with get_db() as db:
        logs = db.query(RemediationLog).all()
        data = [{
            'action': l.action,
            'status_from': l.status_from.value if l.status_from else '',
            'status_to': l.status_to.value if l.status_to else '',
            'details': l.details,
            'performed_by': l.performed_by,
            'created_at': l.created_at.isoformat()
        } for l in logs]
    return jsonify(data)


@app.route('/api/data/unresolved-cases', methods=['GET'])
def get_unresolved_cases():
    """Get unresolved cases"""
    with get_db() as db:
        cases = db.query(UnresolvedCase).all()
        data = [{
            'reason': c.reason,
            'details': c.details,
            'escalation_required': c.escalation_required,
            'created_at': c.created_at.isoformat()
        } for c in cases]
    return jsonify(data)


@app.route('/api/data/blockers', methods=['GET'])
def get_blockers():
    """Get blocker records"""
    with get_db() as db:
        blockers = db.query(BlockerRecord).all()
        data = [{
            'blocker_type': b.blocker_type.value if b.blocker_type else '',
            'blocker_probability': b.blocker_probability,
            'blocker_details': b.blocker_details,
            'resolved': b.resolved
        } for b in blockers]
    return jsonify(data)


@app.route('/api/data/remediation-guides', methods=['GET'])
def get_remediation_guides():
    """Get all remediation guides"""
    with get_db() as db:
        guides = db.query(RemediationGuide).all()
        data = []
        for guide in guides:
            # Compute steps_count from remediation_steps JSON or full_guide_json
            steps = 0
            if getattr(guide, 'remediation_steps', None):
                try:
                    steps = len(guide.remediation_steps)
                except Exception:
                    steps = 0
            elif getattr(guide, 'full_guide_json', None):
                steps = len(guide.full_guide_json.get('steps', [])) if guide.full_guide_json else 0

            # Map severity from steps count (fallback)
            if steps >= 9:
                severity = 'Critical'
            elif steps >= 7:
                severity = 'High'
            elif steps >= 4:
                severity = 'Medium'
            else:
                severity = 'Low'

            title = guide.full_guide_json.get('title') if guide.full_guide_json else f"Guide {guide.id}"
            description = guide.full_guide_json.get('description') if guide.full_guide_json else ''

            data.append({
                'id': guide.id,
                'title': title,
                'description': description,
                'steps_count': steps,
                'severity': severity,
                'estimated_time_hours': guide.estimated_time_hours,
                'success_rate': guide.success_rate
            })
    return jsonify(data)


@app.route('/api/data/stats', methods=['GET'])
def get_stats():
    """Get database statistics"""
    with get_db() as db:
        total_vulns = db.query(VulnerabilityRecord).count()
        urgent_vulns = db.query(VulnerabilityRecord).filter(VulnerabilityRecord.urgent_risk == True).count()
        with_blockers = db.query(VulnerabilityRecord).filter(VulnerabilityRecord.has_blocker == True).count()
        
        status_dist = {}
        for vuln in db.query(VulnerabilityRecord).all():
            status = vuln.status.value if vuln.status else 'unknown'
            status_dist[status] = status_dist.get(status, 0) + 1
        
        cvss_dist = {}
        for vuln in db.query(VulnerabilityRecord).all():
            severity = 'Critical' if vuln.cvss_base_score >= 9 else 'High' if vuln.cvss_base_score >= 7 else 'Medium'
            cvss_dist[severity] = cvss_dist.get(severity, 0) + 1
        
        # Remediation guides stats
        guides = db.query(RemediationGuide).all()
        guides_by_severity = {}
        guides_by_steps = {}
        for guide in guides:
            # Determine steps from remediation_steps or full_guide_json
            steps = 0
            if getattr(guide, 'remediation_steps', None):
                try:
                    steps = len(guide.remediation_steps)
                except Exception:
                    steps = 0
            elif getattr(guide, 'full_guide_json', None):
                steps = len(guide.full_guide_json.get('steps', [])) if guide.full_guide_json else 0

            # Map severity by steps (fallback). If CVSS or other severity stored, prefer that.
            if getattr(guide, 'cve', None) and getattr(guide, 'qid', None):
                # No explicit CVSS saved on guide; use steps-based mapping
                pass

            if steps >= 9:
                severity = 'Critical'
            elif steps >= 7:
                severity = 'High'
            elif steps >= 4:
                severity = 'Medium'
            else:
                severity = 'Low'

            guides_by_severity[severity] = guides_by_severity.get(severity, 0) + 1

            if steps <= 2:
                guides_by_steps['1-2'] = guides_by_steps.get('1-2', 0) + 1
            elif steps <= 4:
                guides_by_steps['3-4'] = guides_by_steps.get('3-4', 0) + 1
            elif steps <= 6:
                guides_by_steps['5-6'] = guides_by_steps.get('5-6', 0) + 1
            else:
                guides_by_steps['7+'] = guides_by_steps.get('7+', 0) + 1
        
        return jsonify({
            'total_vulnerabilities': total_vulns,
            'urgent_vulnerabilities': urgent_vulns,
            'with_blockers': with_blockers,
            'ml_model_versions': db.query(MLModelVersion).count(),
            'historical_fixes': db.query(HistoricalFix).count(),
            'remediation_logs': db.query(RemediationLog).count(),
            'unresolved_cases': db.query(UnresolvedCase).count(),
            'status_distribution': status_dist,
            'cvss_distribution': cvss_dist,
            'guides_critical': guides_by_severity.get('Critical', 0),
            'guides_high': guides_by_severity.get('High', 0),
            'guides_medium': guides_by_severity.get('Medium', 0),
            'guides_low': guides_by_severity.get('Low', 0),
            'guides_1_2_steps': guides_by_steps.get('1-2', 0),
            'guides_3_4_steps': guides_by_steps.get('3-4', 0),
            'guides_5_6_steps': guides_by_steps.get('5-6', 0),
            'guides_7_plus_steps': guides_by_steps.get('7+', 0)
        })


# ============================================================================
# PAGE ROUTES
# ============================================================================

@app.route('/')
def index():
    """Main dashboard page"""
    return render_template('dashboard.html', workflow_steps=WORKFLOW_STEPS)


@app.route('/tables')
def tables():
    """Data tables page"""
    return render_template('tables.html')


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
