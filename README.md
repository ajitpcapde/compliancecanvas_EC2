# ☁️ Cloud Compliance Canvas - EC2 Deployment Guide

## Overview

This guide covers deploying the Cloud Compliance Canvas application on an AWS EC2 instance. The deployment includes:

- **Streamlit** web application with production settings
- **Nginx** reverse proxy for SSL/load balancing
- **Systemd** service for process management
- **IAM Role** integration for secure AWS access
- **Environment-based** configuration (replacing Streamlit Cloud secrets)

---

## 📋 Prerequisites

### AWS Requirements

| Requirement | Recommended |
|-------------|-------------|
| EC2 Instance | t3.medium or larger |
| Operating System | Amazon Linux 2023 or Ubuntu 22.04 |
| Storage | 20 GB gp3 EBS |
| Security Group | Ports 22 (SSH), 80 (HTTP), 443 (HTTPS) |
| IAM Role | See IAM Policy section |

### IAM Role Policy

Create an IAM role with the following policy and attach it to your EC2 instance:

```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "dynamodb:GetItem",
                "dynamodb:PutItem",
                "dynamodb:Query",
                "dynamodb:Scan",
                "dynamodb:UpdateItem",
                "dynamodb:DeleteItem"
            ],
            "Resource": [
                "arn:aws:dynamodb:*:*:table/security-threats",
                "arn:aws:dynamodb:*:*:table/mode-configuration",
                "arn:aws:dynamodb:*:*:table/approval-requests"
            ]
        },
        {
            "Effect": "Allow",
            "Action": [
                "sns:Publish"
            ],
            "Resource": "arn:aws:sns:*:*:security-threat-alerts"
        },
        {
            "Effect": "Allow",
            "Action": [
                "cloudwatch:PutMetricData",
                "cloudwatch:GetMetricData"
            ],
            "Resource": "*"
        },
        {
            "Effect": "Allow",
            "Action": [
                "sts:GetCallerIdentity"
            ],
            "Resource": "*"
        }
    ]
}
```

---

## 🚀 Quick Start Deployment

### Step 1: Launch EC2 Instance

```bash
# Using AWS CLI
aws ec2 run-instances \
    --image-id ami-0c55b159cbfafe1f0 \
    --instance-type t3.medium \
    --key-name your-key-pair \
    --security-group-ids sg-xxxxxxxx \
    --iam-instance-profile Name=ComplianceCanvasRole \
    --tag-specifications 'ResourceType=instance,Tags=[{Key=Name,Value=compliance-canvas}]'
```

### Step 2: Connect to Instance

```bash
ssh -i your-key.pem ec2-user@your-instance-ip
# Or for Ubuntu:
ssh -i your-key.pem ubuntu@your-instance-ip
```

### Step 3: Run Setup Script

```bash
# Clone or upload the deployment package
git clone https://github.com/your-org/compliance-canvas.git
cd compliance-canvas/ec2-deployment

# Make scripts executable
chmod +x scripts/*.sh

# Run setup (as root)
sudo ./scripts/setup-ec2.sh
```

### Step 4: Configure Application

```bash
# Edit environment configuration
sudo nano /etc/compliance-canvas/.env

# Update these values:
# - AWS_DEFAULT_REGION
# - ANTHROPIC_API_KEY (for AI features)
# - ADMIN_PASSWORD
```

### Step 5: Deploy Application Files

```bash
# Copy your application files
sudo cp -r ../compliancfinops/* /opt/compliance-canvas/
sudo cp ec2_config.py streamlit_app_ec2.py /opt/compliance-canvas/

# Run deployment script
sudo ./scripts/deploy-app.sh
```

### Step 6: Verify Deployment

```bash
# Check service status
sudo systemctl status compliance-canvas

# View logs
sudo journalctl -u compliance-canvas -f

# Test application
curl http://localhost:8501/_stcore/health
```

---

## 📁 Directory Structure

After deployment, your EC2 instance will have this structure:

```
/opt/compliance-canvas/
├── venv/                    # Python virtual environment
├── logs/                    # Application logs
├── data/                    # Application data
├── backups/                 # Deployment backups
├── scripts/                 # Maintenance scripts
│   ├── start.sh
│   ├── stop.sh
│   ├── restart.sh
│   ├── status.sh
│   └── update.sh
├── streamlit_app.py         # Main application
├── streamlit_app_ec2.py     # EC2 launcher
├── ec2_config.py            # Configuration loader
├── requirements.txt         # Python dependencies
└── *.py                     # Other application modules

/etc/compliance-canvas/
└── .env                     # Environment configuration

/var/log/compliance-canvas/
└── app.log                  # Application logs
```

---

## ⚙️ Configuration Reference

### Environment Variables (.env)

| Variable | Description | Default |
|----------|-------------|---------|
| `AWS_DEFAULT_REGION` | AWS region | us-east-1 |
| `AWS_ACCESS_KEY_ID` | AWS access key (optional with IAM role) | - |
| `AWS_SECRET_ACCESS_KEY` | AWS secret key (optional with IAM role) | - |
| `AWS_THREATS_TABLE` | DynamoDB table for threats | security-threats |
| `ANTHROPIC_API_KEY` | Claude API key for AI features | - |
| `APP_MODE` | Application mode (demo/live) | demo |
| `ADMIN_PASSWORD` | Admin password for settings | - |
| `REQUIRE_MFA` | Require MFA for mode switches | true |
| `AUTO_REVERT_HOURS` | Auto-revert to demo after X hours | 4 |

---

## 🔒 Security Best Practices

### 1. Use IAM Roles (Not Access Keys)

```bash
# Verify IAM role is attached
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/

# Should return your role name
```

### 2. Restrict Security Group

```bash
# Allow only necessary ports
aws ec2 authorize-security-group-ingress \
    --group-id sg-xxxxxxxx \
    --protocol tcp \
    --port 443 \
    --cidr YOUR_OFFICE_IP/32
```

### 3. Enable HTTPS with Let's Encrypt

```bash
# Install Certbot
sudo apt install certbot python3-certbot-nginx

# Get certificate
sudo certbot --nginx -d your-domain.com

# Auto-renewal
sudo systemctl enable certbot.timer
```

### 4. Set Strong Admin Password

```bash
# Generate strong password
openssl rand -base64 24

# Update in /etc/compliance-canvas/.env
ADMIN_PASSWORD=your-strong-password
```

---

## 📊 Monitoring & Logging

### View Application Logs

```bash
# Real-time logs
sudo journalctl -u compliance-canvas -f

# Last 100 lines
sudo journalctl -u compliance-canvas -n 100

# Logs from last hour
sudo journalctl -u compliance-canvas --since "1 hour ago"
```

### Check Service Status

```bash
# Service status
sudo systemctl status compliance-canvas

# Nginx status
sudo systemctl status nginx

# Resource usage
htop
```

### CloudWatch Integration (Optional)

```bash
# Install CloudWatch agent
sudo yum install amazon-cloudwatch-agent

# Configure agent
sudo /opt/aws/amazon-cloudwatch-agent/bin/amazon-cloudwatch-agent-config-wizard
```

---

## 🔄 Maintenance Operations

### Restart Application

```bash
sudo systemctl restart compliance-canvas
```

### Update Application

```bash
cd /opt/compliance-canvas
sudo ./scripts/update.sh
```

### View Status

```bash
sudo ./scripts/status.sh
```

### Backup Configuration

```bash
sudo cp /etc/compliance-canvas/.env /etc/compliance-canvas/.env.backup
```

---

## 🐛 Troubleshooting

### Application Won't Start

```bash
# Check logs
sudo journalctl -u compliance-canvas -n 50

# Test manually
source /opt/compliance-canvas/venv/bin/activate
cd /opt/compliance-canvas
streamlit run streamlit_app_ec2.py --server.port 8502
```

### 502 Bad Gateway

```bash
# Check if Streamlit is running
curl http://localhost:8501/_stcore/health

# Restart services
sudo systemctl restart compliance-canvas
sudo systemctl restart nginx
```

### AWS Credentials Issues

```bash
# Test AWS access
aws sts get-caller-identity

# Check IAM role
curl http://169.254.169.254/latest/meta-data/iam/security-credentials/
```

### Permission Denied

```bash
# Fix ownership
sudo chown -R canvas:canvas /opt/compliance-canvas

# Fix permissions
sudo chmod -R 755 /opt/compliance-canvas
```

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                         Internet                             │
└─────────────────────────────┬───────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                    Security Group                            │
│                   (Ports 80, 443)                           │
└─────────────────────────────┬───────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────┐
│                      EC2 Instance                            │
│  ┌─────────────────────────────────────────────────────┐    │
│  │                     Nginx                            │    │
│  │              (Reverse Proxy :80/443)                 │    │
│  └────────────────────────┬────────────────────────────┘    │
│                           │                                  │
│                           ▼                                  │
│  ┌─────────────────────────────────────────────────────┐    │
│  │                   Streamlit                          │    │
│  │           (Cloud Compliance Canvas :8501)            │    │
│  └────────────────────────┬────────────────────────────┘    │
│                           │                                  │
│  ┌────────────────────────┼────────────────────────────┐    │
│  │                   IAM Role                           │    │
│  │            (AWS Service Access)                      │    │
│  └────────────────────────┬────────────────────────────┘    │
└───────────────────────────┼─────────────────────────────────┘
                            │
            ┌───────────────┼───────────────┐
            ▼               ▼               ▼
       ┌─────────┐    ┌─────────┐    ┌─────────┐
       │DynamoDB │    │   SNS   │    │CloudWatch│
       └─────────┘    └─────────┘    └─────────┘
```

---

## 📞 Support

For issues or questions:
1. Check logs: `sudo journalctl -u compliance-canvas -f`
2. Review this guide's troubleshooting section
3. Check AWS service status in your region
4. Contact your organization's cloud team

---

**Version:** 6.0 Enterprise Edition - EC2 Deployment  
**Last Updated:** December 2024
