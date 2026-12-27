#!/usr/bin/env bash
# Temporary. A whole processor at three high rates, once the cookies are older than 5 minutes, as in the night; then half a
# one as in the rehearsal, at the rate that it must not carry.
cd "$(dirname "$0")/../.."
source scripts/load.sh
claim out/third
UP=1; guard compose build api detector cognito runner || leave 7 "an image didn't build"
up
guard sleep 310
SEED=trial-4; fresh 1.0 143.8 6000
for rate in 143.8 187.5 214.1; do step run 1.0 $rate 150 30; done
SEED=rehearsal; fresh 0.5 4.0 720
step rehearsal 0.5 279.2 60 10
