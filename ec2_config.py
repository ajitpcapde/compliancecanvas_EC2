"""
EC2 Configuration Loader for Cloud Compliance Canvas
=====================================================
This module provides a Streamlit-secrets-compatible interface for EC2 deployments.
It loads configuration from environment variables or .env file.

Usage:
    from ec2_config import secrets, load_ec2_config
    
    # Call at app startup
    load_ec2_config()
    
    # Use like Streamlit secrets
    if 'aws' in secrets:
        region = secrets['aws']['region']
"""

import os
import sys
from pathlib import Path
from typing import Dict, Any, Optional
import json
import logging

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger('ec2_config')


class EC2Secrets:
    """
    A Streamlit-secrets-compatible configuration class for EC2 deployments.
    Loads configuration from environment variables or .env file.
    """
    
    def __init__(self):
        self._config: Dict[str, Any] = {}
        self._loaded = False
    
    def load(self, env_file: Optional[str] = None):
        """Load configuration from environment variables and optional .env file"""
        
        # Load from .env file if it exists
        env_paths = [
            env_file,
            '.env',
            '/etc/compliance-canvas/.env',
            os.path.expanduser('~/.compliance-canvas/.env'),
            '/opt/compliance-canvas/.env'
        ]
        
        for env_path in env_paths:
            if env_path and os.path.exists(env_path):
                self._load_env_file(env_path)
                logger.info(f"Loaded configuration from {env_path}")
                break
        
        # Build Streamlit-compatible structure
        self._build_config()
        self._loaded = True
        
        return self
    
    def _load_env_file(self, filepath: str):
        """Parse and load a .env file"""
        try:
            with open(filepath, 'r') as f:
                for line in f:
                    line = line.strip()
                    # Skip comments and empty lines
                    if not line or line.startswith('#'):
                        continue
                    # Parse KEY=VALUE
                    if '=' in line:
                        key, value = line.split('=', 1)
                        key = key.strip()
                        value = value.strip().strip('"').strip("'")
                        os.environ[key] = value
        except Exception as e:
            logger.warning(f"Could not load env file {filepath}: {e}")
    
    def _build_config(self):
        """Build Streamlit-compatible secrets structure from environment variables"""
        
        # AWS Configuration
        aws_config = {
            'region': os.getenv('AWS_DEFAULT_REGION', 'us-east-1'),
            'threats_table': os.getenv('AWS_THREATS_TABLE', 'security-threats'),
            'mode_config_table': os.getenv('AWS_MODE_CONFIG_TABLE', 'mode-configuration'),
            'approval_table': os.getenv('AWS_APPROVAL_TABLE', 'approval-requests'),
            'sns_topic_arn': os.getenv('AWS_SNS_TOPIC_ARN', ''),
        }
        
        # Add credentials if explicitly provided (not recommended for EC2 with IAM roles)
        if os.getenv('AWS_ACCESS_KEY_ID'):
            aws_config['access_key_id'] = os.getenv('AWS_ACCESS_KEY_ID')
            aws_config['secret_access_key'] = os.getenv('AWS_SECRET_ACCESS_KEY', '')
        
        self._config['aws'] = aws_config
        
        # Default section (for legacy compatibility)
        default_config = {}
        if os.getenv('AWS_ACCESS_KEY_ID'):
            default_config['aws_access_key_id'] = os.getenv('AWS_ACCESS_KEY_ID')
            default_config['aws_secret_access_key'] = os.getenv('AWS_SECRET_ACCESS_KEY', '')
        self._config['default'] = default_config
        
        # Anthropic API
        if os.getenv('ANTHROPIC_API_KEY'):
            self._config['anthropic'] = {
                'api_key': os.getenv('ANTHROPIC_API_KEY')
            }
        
        # Application settings
        self._config['app'] = {
            'mode': os.getenv('APP_MODE', 'demo'),
            'port': int(os.getenv('APP_PORT', '8501')),
            'host': os.getenv('APP_HOST', '0.0.0.0'),
            'debug': os.getenv('APP_DEBUG', 'false').lower() == 'true'
        }
        
        # Security settings
        self._config['security'] = {
            'require_mfa': os.getenv('REQUIRE_MFA', 'true').lower() == 'true',
            'auto_revert_hours': int(os.getenv('AUTO_REVERT_HOURS', '4')),
            'ip_whitelist_enabled': os.getenv('IP_WHITELIST_ENABLED', 'true').lower() == 'true',
            'admin_password': os.getenv('ADMIN_PASSWORD', '')
        }
        
        # Optional integrations
        if os.getenv('SLACK_WEBHOOK_URL'):
            self._config['slack'] = {
                'webhook_url': os.getenv('SLACK_WEBHOOK_URL')
            }
        
        if os.getenv('JIRA_API_TOKEN'):
            self._config['jira'] = {
                'api_token': os.getenv('JIRA_API_TOKEN')
            }
    
    def __contains__(self, key: str) -> bool:
        """Support 'key in secrets' syntax"""
        if not self._loaded:
            self.load()
        return key in self._config
    
    def __getitem__(self, key: str) -> Any:
        """Support 'secrets[key]' syntax"""
        if not self._loaded:
            self.load()
        return self._config[key]
    
    def get(self, key: str, default: Any = None) -> Any:
        """Support 'secrets.get(key, default)' syntax"""
        if not self._loaded:
            self.load()
        return self._config.get(key, default)
    
    def keys(self):
        """Return all configuration keys"""
        if not self._loaded:
            self.load()
        return self._config.keys()
    
    def items(self):
        """Return all configuration items"""
        if not self._loaded:
            self.load()
        return self._config.items()
    
    def __repr__(self):
        return f"EC2Secrets(loaded={self._loaded}, sections={list(self._config.keys())})"


# Global secrets instance
secrets = EC2Secrets()


def load_ec2_config(env_file: Optional[str] = None) -> EC2Secrets:
    """
    Load EC2 configuration and set up environment for Streamlit.
    Call this at the start of your application.
    
    Args:
        env_file: Optional path to .env file
    
    Returns:
        EC2Secrets instance
    """
    global secrets
    secrets.load(env_file)
    
    # Set AWS credentials as environment variables for boto3
    if 'aws' in secrets and 'access_key_id' in secrets['aws']:
        os.environ['AWS_ACCESS_KEY_ID'] = secrets['aws']['access_key_id']
        os.environ['AWS_SECRET_ACCESS_KEY'] = secrets['aws']['secret_access_key']
    
    os.environ['AWS_DEFAULT_REGION'] = secrets['aws']['region']
    
    logger.info("EC2 configuration loaded successfully")
    logger.info(f"AWS Region: {secrets['aws']['region']}")
    logger.info(f"Using IAM Role: {'access_key_id' not in secrets['aws']}")
    
    return secrets


def patch_streamlit_secrets():
    """
    Monkey-patch streamlit.secrets to use EC2 configuration.
    Call this before importing Streamlit in your main app.
    """
    try:
        import streamlit as st
        
        # Load EC2 config
        load_ec2_config()
        
        # Replace Streamlit's secrets with our EC2 secrets
        st.secrets = secrets
        
        logger.info("Streamlit secrets patched with EC2 configuration")
        return True
    except ImportError:
        logger.warning("Streamlit not installed, cannot patch secrets")
        return False


def check_aws_credentials() -> Dict[str, Any]:
    """
    Verify AWS credentials are working.
    Returns account information or error details.
    """
    import boto3
    
    try:
        sts = boto3.client('sts')
        identity = sts.get_caller_identity()
        return {
            'status': 'success',
            'account': identity['Account'],
            'arn': identity['Arn'],
            'user_id': identity['UserId']
        }
    except Exception as e:
        return {
            'status': 'error',
            'error': str(e)
        }


def print_config_status():
    """Print current configuration status for debugging"""
    load_ec2_config()
    
    print("\n" + "="*60)
    print("Cloud Compliance Canvas - EC2 Configuration Status")
    print("="*60)
    
    print(f"\n📁 Configuration Sections: {list(secrets.keys())}")
    
    print(f"\n☁️  AWS Configuration:")
    print(f"   Region: {secrets['aws']['region']}")
    print(f"   Using IAM Role: {'access_key_id' not in secrets['aws']}")
    print(f"   Threats Table: {secrets['aws']['threats_table']}")
    
    if 'anthropic' in secrets:
        print(f"\n🤖 Anthropic AI: Configured")
    else:
        print(f"\n🤖 Anthropic AI: Not configured (AI features disabled)")
    
    print(f"\n🔒 Security Settings:")
    print(f"   Require MFA: {secrets['security']['require_mfa']}")
    print(f"   Auto-revert Hours: {secrets['security']['auto_revert_hours']}")
    
    # Test AWS credentials
    print(f"\n🔑 Testing AWS Credentials...")
    cred_status = check_aws_credentials()
    if cred_status['status'] == 'success':
        print(f"   ✅ Connected to AWS Account: {cred_status['account']}")
    else:
        print(f"   ❌ AWS Connection Failed: {cred_status['error']}")
    
    print("\n" + "="*60)


if __name__ == "__main__":
    print_config_status()
