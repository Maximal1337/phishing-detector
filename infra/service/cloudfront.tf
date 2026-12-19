# The public side: TLS for the site's own name, the firewall (waf.tf), and no caching at all. The app answers with
# no-store, and the page's files need the password too, so nothing may be kept at the edge.

# A private path from CloudFront into the VPC: the load balancer needs no public address.
resource "aws_cloudfront_vpc_origin" "alb" {
  vpc_origin_endpoint_config {
    name                   = "${var.name_prefix}-alb"
    arn                    = aws_lb.main.arn
    http_port              = 80 # a required field; nothing listens there
    https_port             = 443
    origin_protocol_policy = "https-only"

    origin_ssl_protocols {
      items    = ["TLSv1.2"]
      quantity = 1
    }
  }
}

data "aws_cloudfront_cache_policy" "disabled" {
  name = "Managed-CachingDisabled"
}

# Every viewer header goes on to the app. Without Authorization no one could sign in; Host is what the load balancer's
# certificate is checked against. The added header carries the visitor's address.
resource "aws_cloudfront_origin_request_policy" "all_headers" {
  name = "${var.name_prefix}-all-headers-and-viewer-address"

  headers_config {
    header_behavior = "allViewerAndWhitelistCloudFront"

    headers {
      items = ["CloudFront-Viewer-Address"]
    }
  }

  query_strings_config {
    query_string_behavior = "all"
  }

  # The app sets no cookies.
  cookies_config {
    cookie_behavior = "none"
  }
}

# The app sends its other security headers itself; it can't know that it is behind HTTPS.
resource "aws_cloudfront_response_headers_policy" "hsts" {
  #checkov:skip=CKV_AWS_259:No preload: that list takes the whole registered domain with every other site on it, and leaving it takes months.
  name = "${var.name_prefix}-hsts"

  security_headers_config {
    strict_transport_security {
      access_control_max_age_sec = 31536000 # a year
      include_subdomains         = false
      preload                    = false
      override                   = true
    }
  }
}

resource "aws_cloudfront_distribution" "main" {
  #checkov:skip=CKV_AWS_86:Logged through the newer log delivery in log_buckets.tf, which this check doesn't know.
  #checkov:skip=CKV_AWS_310:One origin: the load balancer already spans three zones, and a second Region is out of scope.
  #checkov:skip=CKV_AWS_374:Analysts may work from anywhere; access needs the password.
  #checkov:skip=CKV2_AWS_47:The Log4j rules are on; only the one that reads the body counts instead of blocking (waf.tf).
  #checkov:skip=CKV_AWS_305:The app serves its own root path.
  enabled         = true
  comment         = "${var.name_prefix}: ${var.domain_name}"
  aliases         = [var.domain_name]
  price_class     = "PriceClass_100"
  http_version    = "http2and3"
  is_ipv6_enabled = true
  web_acl_id      = aws_wafv2_web_acl.main.arn

  origin {
    origin_id   = "alb"
    domain_name = aws_lb.main.dns_name

    vpc_origin_config {
      vpc_origin_id = aws_cloudfront_vpc_origin.alb.id
    }
  }

  # The API: a client that sends mail to it over plain HTTP gets an error, not a redirect that hides the leak.
  ordered_cache_behavior {
    path_pattern           = "/api/*"
    target_origin_id       = "alb"
    viewer_protocol_policy = "https-only"
    allowed_methods        = ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"]
    cached_methods         = ["GET", "HEAD"]
    compress               = true

    cache_policy_id            = data.aws_cloudfront_cache_policy.disabled.id
    origin_request_policy_id   = aws_cloudfront_origin_request_policy.all_headers.id
    response_headers_policy_id = aws_cloudfront_response_headers_policy.hsts.id
  }

  default_cache_behavior {
    target_origin_id       = "alb"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
    compress               = true

    cache_policy_id            = data.aws_cloudfront_cache_policy.disabled.id
    origin_request_policy_id   = aws_cloudfront_origin_request_policy.all_headers.id
    response_headers_policy_id = aws_cloudfront_response_headers_policy.hsts.id
  }

  viewer_certificate {
    acm_certificate_arn      = aws_acm_certificate_validation.cloudfront.certificate_arn
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1.2_2021"
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  # The load balancer must already accept the origin's connections when the first request comes.
  depends_on = [aws_vpc_security_group_ingress_rule.in]
}
