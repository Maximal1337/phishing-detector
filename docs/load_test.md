# Load test: how many people one copy of the API carries

The rule below was written before the first run. The results come after it.

**Questions.** How many ordinary people does one copy with half a processor carry (the size in `infra/`)? How many times more
does a copy with a whole one carry? At what load should copies be added? What do 1,000 checks cost? Do alarms ring during
ordinary work?

**An ordinary person** is an assumption: in an hour with the page somebody checks 8 mails, looks at the history twice and
opens the page once (the HTML, the script, the styles, `/api/session` and `/api/version`). That is 11 actions or 15 requests,
so one action a second stands for 327 people at work in the same hour. Nobody signs in during the test. The mails are made
up, with the samples' texts, an HTML part and a random attachment: 60 % have 15 KB, 30 % 100 KB, 10 % 800 KB. Each is new, so
no answer comes from the cache. 100 people of one organisation send them, and its history holds 100,000 scans. 52 % of the
actions come with a cookie older than 5 minutes, so that the API renews the sign-in at the stand-in for Cognito.

**The load** (`scripts/load_test.py`) comes at random moments (Poisson), drawn before the step from a recorded seed. The
requests go out at these moments, whether or not earlier answers have come, and every time counts from the planned moment.

**The stack** (`compose.load.yml`, `scripts/load.sh`): every container has a limit of processor and memory. The API has 2 GB
and 0.5 or 1.0 processors, the detector 2.75, the stand-in for Cognito 1.0, the database and the generator 0.5 each, the
cache 0.25: 6 processors and 8 GB together.

## The rule

A **step** is 150 s at one rate; the first 30 s don't count. It has **passed** when all of this is true:

- at least 95 % of the scans were answered whole within 1.0 s; a failed scan counts as a slow one;
- at most 0.5 % of the actions failed: any status but 200, a history that is unavailable, or no whole answer within 10 s;
- the API's container was healthy all the time and never restarted.

A step is **valid**, which is decided before anybody looks at its times, when the generator handed at least 99 % of the
actions out within 50 ms of their moment (waiting for a free thread afterwards is part of the answer's time, not of this);
other programs on the machine took at most 0.5 processors over the step, and never more than a whole one for a minute; each
of the helpers (the detector, the database, the stand-in for Cognito, the cache and the generator) took less than 80 % of its
limit, and none was held back by it in more than 5 % of its periods of 0.1 s. Only periods in which the container did
something count, and a quiet helper has few: one of them can be more than 1 %, and it delays an answer by less than 0.1 s. A
step that isn't valid is repeated once. If it isn't valid again because of other programs, or before any step of the run has
passed, the run is void, and is repeated once at the end of the night. What is void then waits for one more night, with the
same rule.

**Rates**, in actions a second; four rows are a factor of 1.7:
4.0 4.6 5.2 6.0 6.8 7.8 8.9 10.1 11.6 13.2 15.1 17.2 19.7 22.4 25.6 29.3 33.4 38.1 43.6 49.7 56.8 64.9 74.1 84.6 96.6
110.3 126.0 143.8 164.2 187.5 214.1 244.5 279.2.
The first list ended at 96.6. A trial on another machine, before any run here, used so little processor that both copies
would probably have passed the whole list; nobody looked at its answer times. (An earlier trial, whose times we did see, had
mails that have been corrected since.)

**A run** begins with a new stack, so that each one meets the same history of 100,000 scans and an empty cache. The API then
warms up for 10 minutes at the run's first rate, always with a whole processor; after that its container is cut down to the
size under test. Then the run goes up the rates. A step that failed is repeated once, with the same moments and mails; the
second failure ends the run, and the **maximum** is the last rate that passed. If the first rate fails twice, the run goes
down until one passes. On the failed step the API must have used at least 80 % of its processor limit; otherwise something
else was the limit, and the whole test stops.

**Warm or cold.** A new JVM first runs code that it hasn't compiled yet, and compiling takes processor time. Both sizes are
therefore measured with code that is equally warm. When the first rate of a run fails twice, the processor time for each
planned action there is compared with the one on the last step of the same run: if it was higher by 15 % or more, the API was
still cold, and the run is void and waits for another night. A new copy in use has no such help, and carries less until it is
warm. In a trial on another machine, one with half a processor used all of it for about 6 minutes at 84.6 actions a second,
and went down to its lasting 0.3 after 7 to 8; one with a whole processor needed about 4 minutes at 164.2.

**The order.** First a rehearsal with half a processor: 4 actions a second must pass and 279.2 must not, otherwise nothing
else begins. One pilot for each size (a minute at every second rate until the first failure) only sets the first rate of the
runs: two rows below the last one that passed. These three share one stack, and before each of them a new API warms up at 4
actions a second for 3 minutes. If the stand-in for Cognito takes more than 80 % of its processor in a pilot or is held back
by its limit, 26 % of the actions renew the sign-in in all later runs, and the results say so. Then six runs: ½, 1, 1, ½, ½,
1 processors, three pairs, each pair with its own seed. At last half an hour with half a processor at 60 % of the median of
its three maxima, on a new stack and after the same warm-up as a run.

**Half against one.** In each pair, how many rows further did the whole processor get? The median decides: 5 or more: it
carries at least 1.7 times as much. 3 or fewer: less than that. Exactly 4: not clear, somewhere between 1.49 and 1.94 times.
It is also not clear when the pairs differ by more than 2 rows, or when fewer than three pairs are valid. No pairs are added.

**A run that can't go on because of a helper.** When a step isn't valid twice, only because of the helpers or the generator,
and an earlier step of the run has passed, the run is not void and isn't repeated: its maximum is "at least" the last rate
that passed. The same holds for a run that passes the last rate of the list. Thrown away, high results would be lost more
often than low ones. With such a run of the whole processor the pair's difference is "at least N rows": 5 or more is an
answer, fewer is not clear. With such a run of the half one the pair isn't valid.

Biases known beforehand: the hard processor limit of the local containers holds a small copy back more often than Fargate
does, so the factor measured here is rather too high. The API talks to the database and to the stand-in for Cognito without
TLS here, which saves it work, so the number of people is rather too high as well.

## Results

Not run yet.
