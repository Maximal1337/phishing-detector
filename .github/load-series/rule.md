# The series on GitHub Actions: what differs from docs/load_test.md

Temporary, on a branch that is never merged. Written before the first run of the series; the results go into
docs/load_test.md. The commit under test is 7c6cb15: outside `.github` this branch has no changes to it, and the job checks that.
The rates, the mails, the profile, "valid", "passed", the warm-up, the maximum and the order stay as they are there.

**Why here.** The first machine turned out to be unfit: its host takes processors away for up to 78 ms and doesn't report it.
A runner of GitHub has 4 processors and 16 GB. The containers' limits add up to 6 processors, so the machine itself can be the
limit. The night's hours don't apply; the job's do.

1. **The machine must be left alone.** The job begins and ends with a small process that never rests for a minute (`probe.py`).
   More than 3 pauses over 5 ms in which its own processor time grew: the host took the processor away. At the start the job
   then ends before any load. At the end the job's numbers don't go into the results, and the results say so.
2. **The machine must not be full.** A step with less than 15 % of the machine idle isn't valid, and counts like one with a helper
   above 80 %: the run's maximum is "at least" the last rate that passed.
3. **What the runs can answer is decided by the pilots.** Pairs of both sizes, as in the rule, if the pilot of the whole processor
   ended because the API failed with at least 80 % of its processor used, or if it got at least 5 rows further than the one of the
   half processor. Otherwise "1.7 times as much?" can't be answered here: the whole processor keeps only its pilot, as "at least",
   and all six runs (seeds 1 to 6) and the half hour go to the half one, the size that is to be decided.
4. **The half hour** needs at least three valid runs of the half processor in the same job, and runs at 60 % of their median; of
   an even number of runs the lower one in the middle counts.
5. **Time.** No pair begins after minute 210 of the job, no other run after 250, the half hour not after 285; everything ends at
   330. A run that was cut off has no result. What is left over goes into one more job, whole pairs only, with its own probe,
   rehearsal and pilots; what the first job's pilots decided stays. There are two such jobs at most.
6. **Every job that began a run is reported,** and none is started again because of its numbers.
7. **Machines differ,** by 1.4 times for the same piece of Python in a trial. The job prints its processor's model. The number of
   people for one copy is given for each model and never averaged over two of them. The rows between the two sizes of a pair count
   on any model.

A push to `load-series-trial` runs the same steps, but much shorter, to try these scripts; its numbers aren't used for anything.
