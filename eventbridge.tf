# RULE 1: Detect ANY Root Account Activity (Login or API Call)

resource "aws_cloudwatch_event_rule" "root_activity" {
  name        = "${var.project_name}-root-activity"
  description = "Triggers on any AWS Root account Console login or API call"

  event_pattern = jsonencode({
    detail-type = [
      "AWS Console Sign In via CloudTrail",
      "AWS API Call via CloudTrail"
    ]
    detail = {
      userIdentity = {
        type = ["Root"]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "root_to_lambda" {
  rule      = aws_cloudwatch_event_rule.root_activity.name
  target_id = "SendRootEventsToLambda"
  arn       = aws_lambda_function.detector.arn
}

resource "aws_lambda_permission" "allow_eventbridge_root" {
  statement_id  = "AllowExecutionFromEventBridgeRoot"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.detector.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.root_activity.arn
}


# RULE 2: Detect High-Risk IAM Privilege Escalation Actions

resource "aws_cloudwatch_event_rule" "iam_escalation" {
  name        = "${var.project_name}-iam-escalation"
  description = "Triggers on high-risk IAM policy, role, and access key changes"

  event_pattern = jsonencode({
    source      = ["aws.iam"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["iam.amazonaws.com"]
      eventName = [
        "AttachUserPolicy",
        "AttachRolePolicy",
        "AttachGroupPolicy",
        "PutUserPolicy",
        "PutRolePolicy",
        "PutGroupPolicy",
        "CreatePolicyVersion",
        "SetDefaultPolicyVersion",
        "UpdateAssumeRolePolicy",
        "CreateAccessKey",
        "AddUserToGroup"
      ]
    }
  })
}

resource "aws_cloudwatch_event_target" "iam_to_lambda" {
  rule      = aws_cloudwatch_event_rule.iam_escalation.name
  target_id = "SendIAMEventsToLambda"
  arn       = aws_lambda_function.detector.arn
}

resource "aws_lambda_permission" "allow_eventbridge_iam" {
  statement_id  = "AllowExecutionFromEventBridgeIAM"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.detector.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.iam_escalation.arn
}