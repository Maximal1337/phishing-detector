resource "aws_ecr_repository" "main" {
  for_each = toset(["api", "detector"])

  name = "${var.name_prefix}/${each.key}"

  # A pushed tag always means the same image; the task definitions name images by digest anyway.
  image_tag_mutability = "IMMUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "KMS"
    kms_key         = aws_kms_key.main["data"].arn
  }
}

# ECR doesn't know what is deployed, so 30 must stay above the pushes between two releases; one push can count as
# several images.
resource "aws_ecr_lifecycle_policy" "main" {
  for_each = aws_ecr_repository.main

  repository = each.value.name

  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Keep the newest 30 images"
      selection    = { tagStatus = "any", countType = "imageCountMoreThan", countNumber = 30 }
      action       = { type = "expire" }
    }]
  })
}
