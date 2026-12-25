variable "aws_profile" {
  description = "The AWS CLI profile created with aws login"
  type        = string
  default     = "security-lab"
}

variable "project_name"{
    description = "prefix added to every AWS resource name"
    type        = string
    default     = "my-project"
    }

variable "alert_email" {
    description = "Email address to send alerts to"
    type        = string
    }