# The public side: TLS for the site's own name, the firewall (waf.tf), and no caching at all: what the api answers belongs
# to one person, and the page's own files are small.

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

# Every viewer header goes on to the app: Host is what the load balancer's certificate is checked against, and the app
# refuses a request that another site's page sends by its Sec-Fetch-Site and Origin headers. The added header carries the
# visitor's address; the app doesn't use it today.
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

  # The two sign-in cookies, encrypted by the api, and no other. Without this CloudFront would also drop the api's
  # Set-Cookie. Not tried: whether it takes names with this prefix.
  cookies_config {
    cookie_behavior = "whitelist"

    cookies {
      items = ["__Host-Http-access", "__Host-Http-refresh"]
    }
  }
}

# The app sends its other security headers itself. It sends no HSTS, so the edge adds it.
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
  #checkov:skip=CKV_AWS_374:People may work from anywhere; every call needs a sign-in.
  #checkov:skip=CKV2_AWS_47:The Log4j rules are on; only the one that reads the body counts instead of blocking (waf.tf).
  #checkov:skip=CKV_AWS_305:The app serves its own root path.
  enabled         = true
  comment         = "${var.name_prefix}: ${var.domain_name}"
  aliases         = [var.domain_name]
  price_class     = "PriceClass_100"
  http_version    = "http2and3"
  is_ipv6_enabled = false # the web firewall counts each IPv6 address alone, and one host has a whole block of them
  web_acl_id      = aws_wafv2_web_acl.main.arn

  origin {
    origin_id   = "alb"
    domain_name = aws_lb.main.dns_name

    vpc_origin_config {
      vpc_origin_id       = aws_cloudfront_vpc_origin.alb.id
      origin_read_timeout = 60 # as long as the load balancer waits; the default of 30 s would cut off a slow scan
    }
  }

  # The API: a client that sends mail to it over plain HTTP gets an error, not a redirect that hides the leak.
  ordered_cache_behavior {
    path_pattern           = "/api/*"
    target_origin_id       = "alb"
    viewer_protocol_policy = "https-only"
    allowed_methods        = ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"]
    cached_methods         = ["GET", "HEAD"]

    cache_policy_id            = data.aws_cloudfront_cache_policy.disabled.id
    origin_request_policy_id   = aws_cloudfront_origin_request_policy.all_headers.id
    response_headers_policy_id = aws_cloudfront_response_headers_policy.hsts.id
  }

  default_cache_behavior {
    target_origin_id       = "alb"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]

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
