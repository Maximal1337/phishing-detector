"""Temporary. notices.py TITLE FILE: a file as notices on the run's page, which can be read without signing in. The runner keeps
ten for each step and cuts each at 4 KB."""
import sys
title, chunks = sys.argv[1], [""]
for line in open(sys.argv[2], errors="replace"):
    line = line[:3000].replace("%", "%25").replace("\r", "").replace("\n", "%0A")
    if len((chunks[-1] + line).encode()) > 3800: chunks.append("")
    chunks[-1] += line
for i, chunk in enumerate(chunks[:10], 1): print(f"::notice title={title} {i} of {len(chunks)}::{chunk}")
