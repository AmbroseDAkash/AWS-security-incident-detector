#cloudwatch log group with 7 days retention
resource "aws_cloudwatch_log_group" "lambda_logs" {
  name              = "/aws/lambda/${var.project_name}-handler"
  retention_in_days = 7
}

#zip lambda function auto before upload
data "archive_file" "lambda_zip" {
type = "zip"
source_file = "${path.module}/lambda_function.py"
output_path = "${path.module}/lambda_function.zip"
}

#IAM Role : Trust Policy(only lambda service can assume this role)
resource "aws_iam_role" "lambda_exec" {
  name = "${var.project_name}-lambda-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "lambda.amazonaws.com"
        }
      },
    ]
  })
}

# IAM policy: least privilege (Inline Policy attached directly to the Lambda role)
resource "aws_iam_role_policy" "lambda_least_privilege" {
  name = "${var.project_name}-least-privilege"
  role = aws_iam_role.lambda_exec.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "WriteCloudWatchLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.lambda_logs.arn}:*"
      },
      {
        Sid      = "WriteDynamoDBIncidents"
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem"]
        Resource = aws_dynamodb_table.security_incidents.arn
      },
      {
        Sid      = "PublishSNSAlerts"
        Effect   = "Allow"
        Action   = ["sns:Publish"]
        Resource = aws_sns_topic.security_alerts.arn
      }
    ]
  })
}

#The lambda function 
resource "aws_lambda_function" "detector"{
function_name = "${var.project_name}-handler"
role = aws_iam_role.lambda_exec.arn
handler = "lambda_function.lambda_handler"
runtime = "python3.13"
filename = data.archive_file.lambda_zip.output_path
source_code_hash = data.archive_file.lambda_zip.output_base64sha256
timeout = 10
memory_size = 128

environment {
variables = {
DYNAMODB_TABLE = aws_dynamodb_table.security_incidents.name
SNS_TOPIC_ARN = aws_sns_topic.security_alerts.arn
}
}

depends_on = [aws_cloudwatch_log_group.lambda_logs]
}