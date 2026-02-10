"""
LangGraph Orchestrator: Coordinates all agents in the vulnerability remediation flow
"""
import logging
from typing import Dict, Any, List
from langgraph.graph import StateGraph, END
from sqlalchemy.orm import Session
from typing import TypedDict

from db.session import get_db
from db.models import VulnerabilityRecord, VulnerabilityStatus
from agents.ingestion_agent import IngestionAgent
from agents.classification_agent import ClassificationAgent
from agents.risk_agent import RiskAssessmentAgent
from agents.solution_detection_agent import SolutionDetectionAgent
from agents.ml_solution_agent import MLSolutionAgent
from agents.consolidation_agent import ConsolidationAgent
from agents.blocker_agent import BlockerDetectionAgent
from agents.remediation_agent import RemediationOrchestratorAgent
from agents.validation_agent import ValidationAgent

logger = logging.getLogger(__name__)


class VulnerabilityFlowState(TypedDict):
    """State for the vulnerability remediation flow"""
    vulnerability_ids: List[int]
    current_step: str
    errors: List[str]
    stats: Dict[str, Any]


def create_vulnerability_flow(
    servicenow_url: str,
    servicenow_token: str,
    risk_model_path: str = None,
    solution_model_path: str = None,
    blocker_model_path: str = None
) -> StateGraph:
    """
    Create the LangGraph flow for vulnerability remediation
    
    Args:
        servicenow_url: ServiceNow instance URL
        servicenow_token: ServiceNow API token
        risk_model_path: Path to risk model
        solution_model_path: Path to solution model
        blocker_model_path: Path to blocker model
        
    Returns:
        Configured StateGraph
    """
    
    # Initialize agents
    ingestion_agent = IngestionAgent(servicenow_url, servicenow_token)
    classification_agent = ClassificationAgent()
    risk_agent = RiskAssessmentAgent(risk_model_path=risk_model_path)
    solution_detection_agent = SolutionDetectionAgent()
    ml_solution_agent = MLSolutionAgent(model_path=solution_model_path)
    consolidation_agent = ConsolidationAgent()
    blocker_agent = BlockerDetectionAgent(model_path=blocker_model_path)
    remediation_agent = RemediationOrchestratorAgent()
    validation_agent = ValidationAgent(servicenow_url, servicenow_token)
    
    # Define node functions
    def ingestion_node(state: Dict) -> Dict:
        """Ingestion step"""
        logger.info("Starting ingestion step")
        state["current_step"] = "ingestion"
        
        try:
            with get_db() as db:
                # Process incremental load
                count = ingestion_agent.process_incremental_load()
                
                # Get ingested vulnerability IDs
                ingested = db.query(VulnerabilityRecord).filter(
                    VulnerabilityRecord.status == VulnerabilityStatus.INGESTED
                ).limit(1000).all()
                
                vuln_ids = [v.id for v in ingested]
                state["vulnerability_ids"] = vuln_ids
                state["stats"]["ingested"] = len(vuln_ids)
                
                logger.info(f"Ingested {len(vuln_ids)} vulnerabilities")
                
        except Exception as e:
            error_msg = f"Ingestion error: {str(e)}"
            logger.error(error_msg)
            state["errors"].append(error_msg)
        
        return state
    
    def classification_node(state: Dict) -> Dict:
        """Classification step"""
        logger.info("Starting classification step")
        state["current_step"] = "classification"
        
        try:
            with get_db() as db:
                results = classification_agent.process_pending_classifications(db)
                state["stats"]["classification"] = results
                
                # Get classified new vulnerabilities
                new_vulns = db.query(VulnerabilityRecord).filter(
                    VulnerabilityRecord.status == VulnerabilityStatus.CLASSIFIED,
                    VulnerabilityRecord.is_new == True
                ).limit(1000).all()
                
                state["vulnerability_ids"] = [v.id for v in new_vulns]
                logger.info(f"Classified {results['new']} new vulnerabilities")
                
        except Exception as e:
            error_msg = f"Classification error: {str(e)}"
            logger.error(error_msg)
            state["errors"].append(error_msg)
        
        return state
    
    def risk_assessment_node(state: Dict) -> Dict:
        """Risk assessment step"""
        logger.info("Starting risk assessment step")
        state["current_step"] = "risk_assessment"
        
        try:
            with get_db() as db:
                results = risk_agent.process_pending_assessments(db)
                state["stats"]["risk_assessment"] = results
                
                # Get urgent risk vulnerabilities
                urgent_vulns = db.query(VulnerabilityRecord).filter(
                    VulnerabilityRecord.status == VulnerabilityStatus.RISK_ASSESSED,
                    VulnerabilityRecord.urgent_risk == True
                ).limit(1000).all()
                
                state["vulnerability_ids"] = [v.id for v in urgent_vulns]
                logger.info(f"Assessed {results['urgent']} urgent risk vulnerabilities")
                
        except Exception as e:
            error_msg = f"Risk assessment error: {str(e)}"
            logger.error(error_msg)
            state["errors"].append(error_msg)
        
        return state
    
    def solution_detection_node(state: Dict) -> Dict:
        """Solution detection step"""
        logger.info("Starting solution detection step")
        state["current_step"] = "solution_detection"
        
        try:
            with get_db() as db:
                results = solution_detection_agent.process_pending_detections(db)
                state["stats"]["solution_detection"] = results
                
                # Get vulnerabilities without solutions
                no_solution_vulns = db.query(VulnerabilityRecord).filter(
                    VulnerabilityRecord.status == VulnerabilityStatus.RISK_ASSESSED,
                    VulnerabilityRecord.solution_exists == False
                ).limit(1000).all()
                
                state["vulnerability_ids"] = [v.id for v in no_solution_vulns]
                logger.info(f"Found {results['not_found']} vulnerabilities without solutions")
                
        except Exception as e:
            error_msg = f"Solution detection error: {str(e)}"
            logger.error(error_msg)
            state["errors"].append(error_msg)
        
        return state
    
    def ml_solution_node(state: Dict) -> Dict:
        """ML solution prediction step"""
        logger.info("Starting ML solution prediction step")
        state["current_step"] = "ml_solution"
        
        try:
            with get_db() as db:
                results = ml_solution_agent.process_pending_predictions(db)
                state["stats"]["ml_solution"] = results
                logger.info(f"Predicted solutions for {results['predicted']} vulnerabilities")
                
        except Exception as e:
            error_msg = f"ML solution prediction error: {str(e)}"
            logger.error(error_msg)
            state["errors"].append(error_msg)
        
        return state
    
    def consolidation_node(state: Dict) -> Dict:
        """Consolidation step"""
        logger.info("Starting consolidation step")
        state["current_step"] = "consolidation"
        
        try:
            with get_db() as db:
                results = consolidation_agent.process_pending_consolidations(db)
                state["stats"]["consolidation"] = results
                logger.info(f"Consolidated {results['consolidated']} vulnerabilities")
                
        except Exception as e:
            error_msg = f"Consolidation error: {str(e)}"
            logger.error(error_msg)
            state["errors"].append(error_msg)
        
        return state
    
    def blocker_detection_node(state: Dict) -> Dict:
        """Blocker detection step"""
        logger.info("Starting blocker detection step")
        state["current_step"] = "blocker_detection"
        
        try:
            with get_db() as db:
                results = blocker_agent.process_pending_detections(db)
                state["stats"]["blocker_detection"] = results
                logger.info(f"Detected {results['detected']} blockers")
                
        except Exception as e:
            error_msg = f"Blocker detection error: {str(e)}"
            logger.error(error_msg)
            state["errors"].append(error_msg)
        
        return state
    
    def remediation_node(state: Dict) -> Dict:
        """Remediation orchestration step"""
        logger.info("Starting remediation orchestration step")
        state["current_step"] = "remediation"
        
        try:
            with get_db() as db:
                # Process scheduled remediations
                scheduled_results = remediation_agent.process_scheduled_remediations(db)
                
                # Check for overdue
                overdue = remediation_agent.check_overdue_remediations(db)
                
                state["stats"]["remediation"] = {
                    "scheduled": scheduled_results,
                    "overdue_count": len(overdue)
                }
                logger.info(f"Processed {scheduled_results['started']} scheduled remediations")
                
        except Exception as e:
            error_msg = f"Remediation error: {str(e)}"
            logger.error(error_msg)
            state["errors"].append(error_msg)
        
        return state
    
    def validation_node(state: Dict) -> Dict:
        """Validation step"""
        logger.info("Starting validation step")
        state["current_step"] = "validation"
        
        try:
            with get_db() as db:
                results = validation_agent.process_pending_validations(db)
                state["stats"]["validation"] = results
                logger.info(f"Validated {results['validated']} remediations")
                
        except Exception as e:
            error_msg = f"Validation error: {str(e)}"
            logger.error(error_msg)
            state["errors"].append(error_msg)
        
        return state
    
    # Create graph
    workflow = StateGraph(VulnerabilityFlowState)
    
    # Add nodes
    workflow.add_node("ingestion", ingestion_node)
    workflow.add_node("classification", classification_node)
    workflow.add_node("risk_assessment", risk_assessment_node)
    workflow.add_node("solution_detection", solution_detection_node)
    workflow.add_node("ml_solution", ml_solution_node)
    workflow.add_node("consolidation", consolidation_node)
    workflow.add_node("blocker_detection", blocker_detection_node)
    workflow.add_node("remediation", remediation_node)
    workflow.add_node("validation", validation_node)
    
    # Define edges (flow)
    workflow.set_entry_point("ingestion")
    workflow.add_edge("ingestion", "classification")
    workflow.add_edge("classification", "risk_assessment")
    workflow.add_edge("risk_assessment", "solution_detection")
    workflow.add_edge("solution_detection", "ml_solution")
    workflow.add_edge("ml_solution", "consolidation")
    workflow.add_edge("consolidation", "blocker_detection")
    workflow.add_edge("blocker_detection", "remediation")
    workflow.add_edge("remediation", "validation")
    workflow.add_edge("validation", END)
    
    return workflow.compile()


def run_vulnerability_flow(
    servicenow_url: str,
    servicenow_token: str,
    risk_model_path: str = None,
    solution_model_path: str = None,
    blocker_model_path: str = None
) -> Dict:
    """
    Run the complete vulnerability remediation flow
    
    Args:
        servicenow_url: ServiceNow instance URL
        servicenow_token: ServiceNow API token
        risk_model_path: Path to risk model
        solution_model_path: Path to solution model
        blocker_model_path: Path to blocker model
        
    Returns:
        Final state dictionary with statistics
    """
    flow = create_vulnerability_flow(
        servicenow_url,
        servicenow_token,
        risk_model_path,
        solution_model_path,
        blocker_model_path
    )
    
    initial_state = {
        "vulnerability_ids": [],
        "current_step": "",
        "errors": [],
        "stats": {}
    }
    
    final_state = flow.invoke(initial_state)
    
    return final_state
