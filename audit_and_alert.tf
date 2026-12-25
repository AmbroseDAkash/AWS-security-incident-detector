#DynamoDB - Permanent forensic audit logs

resource "aws_dynamodb_table" "security_incidents"{
name = "${var.project_name}-incidents"
billing_mode = "PROVISIONED"
read_capacity = 5
write_capacity = 5
hash_key = "incident_id"

#primary key
attribute{
name = "incident_id"
type = "S" # "S" = String, "N" = Number, "B" = Binary
}
}

#SNS Topic -  broadcasts alerts 
resource "aws_sns_topic" "security_alerts"{
name = "${var.project_name}-alerts"
}

#SNS subscription - connects email to the topic
resource "aws_sns_topic_subscription" "email_alerts"{
topic_arn = aws_sns_topic.security_alerts.arn
protocol = "email"
endpoint = var.alert_email
}