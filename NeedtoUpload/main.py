"""
Main entry point for Vulnerability Remediation Platform
"""
import os
import logging
import argparse
from dotenv import load_dotenv

from db.session import init_db
from orchestrator.flow import run_vulnerability_flow

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Load environment variables
load_dotenv()


def main():
    """Main function"""
    parser = argparse.ArgumentParser(
        description="ServiceNow-Qualys Vulnerability Remediation Platform"
    )
    parser.add_argument(
        "--init-db",
        action="store_true",
        help="Initialize database tables"
    )
    parser.add_argument(
        "--run-flow",
        action="store_true",
        help="Run the complete vulnerability remediation flow"
    )
    parser.add_argument(
        "--servicenow-url",
        type=str,
        default=os.getenv("SERVICENOW_URL"),
        help="ServiceNow instance URL"
    )
    parser.add_argument(
        "--servicenow-token",
        type=str,
        default=os.getenv("SERVICENOW_TOKEN"),
        help="ServiceNow API token"
    )
    parser.add_argument(
        "--risk-model",
        type=str,
        default=os.getenv("RISK_MODEL_PATH", "models/risk_model.joblib"),
        help="Path to risk model"
    )
    parser.add_argument(
        "--solution-model",
        type=str,
        default=os.getenv("SOLUTION_MODEL_PATH", "models/solution_model.joblib"),
        help="Path to solution model"
    )
    parser.add_argument(
        "--blocker-model",
        type=str,
        default=os.getenv("BLOCKER_MODEL_PATH", "models/blocker_model.joblib"),
        help="Path to blocker model"
    )
    
    args = parser.parse_args()
    
    # Initialize database if requested
    if args.init_db:
        logger.info("Initializing database...")
        init_db()
        logger.info("Database initialized successfully")
        return
    
    # Validate required parameters for flow
    if args.run_flow:
        if not args.servicenow_url:
            logger.error("ServiceNow URL is required. Set SERVICENOW_URL env var or use --servicenow-url")
            return
        
        if not args.servicenow_token:
            logger.error("ServiceNow token is required. Set SERVICENOW_TOKEN env var or use --servicenow-token")
            return
        
        logger.info("Running vulnerability remediation flow...")
        
        try:
            final_state = run_vulnerability_flow(
                servicenow_url=args.servicenow_url,
                servicenow_token=args.servicenow_token,
                risk_model_path=args.risk_model,
                solution_model_path=args.solution_model,
                blocker_model_path=args.blocker_model
            )
            
            logger.info("Flow completed successfully")
            logger.info(f"Final statistics: {final_state.get('stats', {})}")
            
            if final_state.get('errors'):
                logger.warning(f"Errors encountered: {final_state['errors']}")
                
        except Exception as e:
            logger.error(f"Error running flow: {e}", exc_info=True)
            return
    
    if not args.init_db and not args.run_flow:
        parser.print_help()


if __name__ == "__main__":
    main()
