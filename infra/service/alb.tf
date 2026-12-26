# Internal: it has no public address, and only CloudFront's VPC origin can reach it.

resource "aws_lb" "main" {
  name               = var.name_prefix
  internal           = true
  load_balancer_type = "application"
  security_groups    = [aws_security_group.alb.id]
  subnets            = local.subnet_ids

  # Refuses every request that two HTTP parsers could read differently, also some harmless unusual ones.
  desync_mitigation_mode     = "strictest"
  drop_invalid_header_fields = true
  preserve_host_header       = true
  idle_timeout               = 60 # below Tomcat's 75 s, so the app never closes a connection the balancer still uses
  enable_deletion_protection = true

  access_logs {
    bucket  = aws_s3_bucket.logs["alb"].id
    enabled = true
  }

  depends_on = [aws_s3_bucket_policy.logs]
}

resource "aws_lb_target_group" "api" {
  #checkov:skip=CKV_AWS_378:The certificate ends at the load balancer; this hop stays inside the private subnets.
  name                 = "${var.name_prefix}-api"
  vpc_id               = local.platform.vpc_id
  target_type          = "ip"
  protocol             = "HTTP"
  port                 = 8000
  deregistration_delay = 30

  # /readyz, not /healthz: an instance gets people only when its first slow calls are done. A new one needs one good answer;
  # after three bad ones in a row, which its start usually takes, two.
  health_check {
    path                = "/readyz"
    matcher             = "200"
    interval            = 10
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 3
  }
}

# The only listener: there is no port 80, not even for a redirect, because CloudFront does that.
resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.main.arn
  protocol          = "HTTPS"
  port              = 443
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
  certificate_arn   = aws_acm_certificate_validation.alb.certificate_arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.api.arn
  }
}
