import json
import os
import uuid
from datetime import datetime, timezone
import boto3

# Initialize AWS SDK clients outside the handler so Lambda reuses them across runs
dynamodb = boto3.resource("dynamodb")
sns = boto3.client("sns")

# Read table name & topic ARN from Terraform-injected environment variables
TABLE_NAME = os.environ["DYNAMODB_TABLE"]
SNS_TOPIC_ARN = os.environ["SNS_TOPIC_ARN"]


def lambda_handler(event, context):
    # Extract CloudTrail event metadata sent by EventBridge
    detail = event.get("detail", {})
    user_identity = detail.get("userIdentity", {})

    event_name = detail.get("eventName", "UnknownEvent")
    event_source = detail.get("eventSource", "UnknownSource")
    actor_type = user_identity.get("type", "Unknown")
    actor_arn = user_identity.get("arn", user_identity.get("principalId", "Unknown"))
    source_ip = detail.get("sourceIPAddress", "Unknown")
    user_agent = detail.get("userAgent", "Unknown")
    aws_region = detail.get("awsRegion", event.get("region", "us-east-1"))
    event_time = detail.get("eventTime", datetime.now(timezone.utc).isoformat())
    request_params = detail.get("requestParameters") or {}

    # Classify severity based on actor and requested permissions
    params_str = json.dumps(request_params)
    if actor_type == "Root":
        severity = "CRITICAL"
        alert_type = "ROOT ACCOUNT ACTIVITY"
    elif "AdministratorAccess" in params_str or '"*"' in params_str:
        severity = "CRITICAL"
        alert_type = "ADMIN PRIVILEGE ESCALATION"
    else:
        severity = "HIGH"
        alert_type = "IAM PRIVILEGE CHANGE"

    # Generate a unique partition key for DynamoDB
    incident_id = str(uuid.uuid4())

    # 1. Write forensic record to DynamoDB
    table = dynamodb.Table(TABLE_NAME)
    table.put_item(
        Item={
            "incident_id": incident_id,
            "timestamp": event_time,
            "severity": severity,
            "alert_type": alert_type,
            "event_name": event_name,
            "event_source": event_source,
            "actor_type": actor_type,
            "actor_arn": actor_arn,
            "source_ip": source_ip,
            "aws_region": aws_region,
            "request_parameters": params_str[:2000],
        }
    )

    # 2. Publish formatted alert to SNS
    subject = f"[{severity}] AWS Security Alert: {alert_type} ({event_name})"
    message = (
        f"AWS Security Alert Triggered\n"
        f"{'=' * 40}\n"
        f"Severity:    {severity}\n"
        f"Alert Type:  {alert_type}\n"
        f"Event:       {event_name} ({event_source})\n"
        f"Actor Type:  {actor_type}\n"
        f"Actor ARN:   {actor_arn}\n"
        f"Source IP:   {source_ip}\n"
        f"Region:      {aws_region}\n"
        f"Time (UTC):  {event_time}\n"
        f"User Agent:  {user_agent}\n"
        f"Incident ID: {incident_id}\n\n"
        f"Request Parameters:\n{json.dumps(request_params, indent=2)}\n"
    )

    sns.publish(
        TopicArn=SNS_TOPIC_ARN,
        Subject=subject[:100], # SNS subjects are capped at 100 characters
        Message=message,
    )

    return {"statusCode": 200, "incident_id": incident_id}