# AWS Automated Security Incident Detector

![Terraform](https://img.shields.io/badge/Terraform-%3E%3D1.15.0-7B42BC?logo=terraform&logoColor=white)
![AWS](https://img.shields.io/badge/AWS-Serverless-FF9900?logo=amazonaws&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.13-3776AB?logo=python&logoColor=white)
![Security](https://img.shields.io/badge/Security-Least%20Privilege-2E7D32)
![Cost](https://img.shields.io/badge/Cost-AWS%20Free%20Tier-0288D1)

An event-driven, serverless AWS security detection and alerting pipeline provisioned entirely with **Terraform**. It monitors AWS CloudTrail management events in real time to detect **Root account activity** and **11 high-risk IAM privilege escalation techniques**, automatically classifies incident severity, persists immutable forensic records in **Amazon DynamoDB**, and dispatches formatted alerts via **Amazon SNS**.

---

## Architecture

![AWS Automated Security Incident Detector Architecture](./Architecture.png)

### Data Flow
1. **Activity Capture:** AWS CloudTrail records account-wide management API calls and Console sign-ins.
2. **Tripwire & Filtering:** Amazon EventBridge (default event bus) evaluates incoming events against two targeted JSON event patterns—dropping harmless read-only noise before Lambda is ever invoked.
3. **Classification & Processing:** A Python 3.13 AWS Lambda function parses the CloudTrail payload, assigns a severity level (`CRITICAL` or `HIGH`), and generates a unique `incident_id` (UUID).
4. **Forensics & Alerting:** The function writes a structured forensic record to DynamoDB, publishes a human-readable alert to SNS (email), and streams execution logs to CloudWatch Logs with a 7-day retention policy.

---

## Security & Engineering Design

* **Strict Least Privilege (IAM):** The Lambda execution role uses an inline policy (`aws_iam_role_policy`) restricted to **3 exact actions on 3 exact resource ARNs** (`logs:CreateLogStream`/`logs:PutLogEvents`, `dynamodb:PutItem`, and `sns:Publish`). Because `dynamodb:GetItem`, `UpdateItem`, and `DeleteItem` are intentionally omitted, the function can append forensic evidence but cannot tamper with historical records.
* **Confused Deputy Prevention:** EventBridge triggers are secured with `aws_lambda_permission` resource-based policies locked to each specific rule's `source_arn`, preventing unauthorized services or rules from invoking the detector.
* **Automated Severity Triage:** Incoming events are dynamically evaluated—Root account usage and grants involving `AdministratorAccess` or wildcard (`"*"`) permissions are escalated to **`CRITICAL`**, while other privilege-modifying IAM calls are classified as **`HIGH`**.
* **Reproducible IaC Packaging:** Uses the `hashicorp/archive` provider and `source_code_hash` so Terraform automatically packages and redeploys `lambda_function.py` whenever the Python handler changes.
* **Free Tier & Cost Guardrails:** Engineered for near-zero operating cost using EventBridge's free default bus, DynamoDB on-demand capacity, 128 MB Lambda memory, and pre-created CloudWatch Log Groups with 7-day retention.

---

## Detection Matrix

### Rule 1: Root Account Activity
Triggers on any `AWS Console Sign In via CloudTrail` or `AWS API Call via CloudTrail` where `userIdentity.type` equals `Root`.

### Rule 2: IAM Privilege Escalation & Persistence (`iam.amazonaws.com`)

| Attack Category | Monitored CloudTrail `eventName` Actions | Security Risk |
| :--- | :--- | :--- |
| **Managed Policy Attachment** | `AttachUserPolicy`, `AttachRolePolicy`, `AttachGroupPolicy` | Attaching high-privilege managed policies (e.g., `AdministratorAccess`) |
| **Inline Policy Injection** | `PutUserPolicy`, `PutRolePolicy`, `PutGroupPolicy` | Embedding custom over-privileged JSON policies directly on identities |
| **Policy Version Tampering** | `CreatePolicyVersion`, `SetDefaultPolicyVersion` | Modifying existing policies or rolling back to permissive versions |
| **Role Hijacking & Persistence** | `UpdateAssumeRolePolicy`, `AddUserToGroup`, `CreateAccessKey` | Altering role trust policies, escalating via groups, or minting backdoor keys |

---

## Repository Structure

```text
.
├── main.tf                # AWS & Archive providers, region configuration, budget guard
├── variables.tf           # Input variable definitions (project_name, alert_email)
├── cloudtrail.tf          # CloudTrail management event logging configuration
├── audit_and_alert.tf     # DynamoDB forensic audit table & SNS email alerting topic
├── lambda.tf              # CloudWatch Log Group, IAM role/inline policy, archive zip, Lambda
├── lambda_function.py     # Python 3.13 event parser, severity classifier, DynamoDB/SNS writer
├── eventbridge.tf         # EventBridge rules, targets, and Lambda resource-based permissions
├── architecture.png       # System architecture diagram
└── .gitignore             # Excludes tfstate, tfvars, local plugins, and build artifacts

## MITRE ATT&CK (Cloud) Mapping

Every detection rule in this pipeline is aligned with real-world cloud adversary techniques from the **MITRE ATT&CK IaaS / Cloud Matrix**:

| Detection Rule | Monitored CloudTrail `eventName` Actions | MITRE ATT&CK Technique | Tactic |
| :--- | :--- | :--- | :--- |
| **Root Account Activity** | `ConsoleLogin`, Root API calls | **T1078.004** — Valid Accounts: Cloud Accounts | Initial Access, Privilege Escalation, Persistence |
| **Managed Policy Attachment** | `AttachUserPolicy`, `AttachRolePolicy`, `AttachGroupPolicy` | **T1098.003** — Account Manipulation: Additional Cloud Roles | Persistence, Privilege Escalation |
| **Inline Policy Injection** | `PutUserPolicy`, `PutRolePolicy`, `PutGroupPolicy` | **T1098.003** — Account Manipulation: Additional Cloud Roles | Persistence, Privilege Escalation |
| **Policy Version Tampering** | `CreatePolicyVersion`, `SetDefaultPolicyVersion` | **T1098.003** — Account Manipulation: Additional Cloud Roles | Persistence, Privilege Escalation |
| **Role & Group Hijacking** | `UpdateAssumeRolePolicy`, `AddUserToGroup` | **T1098.003** — Account Manipulation: Additional Cloud Roles | Persistence, Privilege Escalation |
| **Backdoor Key Creation** | `CreateAccessKey` | **T1098.001** — Account Manipulation: Additional Cloud Credentials | Persistence |

---
