# Load test: how many people one copy of the API carries

The rule below was written before the first run. The results come after it.

**Questions.** How many ordinary people does one copy with half a processor carry (the size in `infra/`)? How many times more
does a copy with a whole one carry? At what load should copies be added? What do 1,000 checks cost? Do alarms ring during
ordinary work?

**An ordinary person** is an assumption: in an hour with the page somebody checks 8 mails, looks at the history twice and opens
the page once (the HTML, the script, the styles, `/api/session` and `/api/version`). That is 11 actions or 15 requests, so one
action a second stands for 327 people at work in the same hour. Nobody signs in during the test. The mails are made up, with
the samples' texts, an HTML part and a random attachment: 60 % have 15 KB, 30 % 100 KB, 10 % 800 KB. Each is new, so no answer
comes from the cache. 100 people of one organisation send them, and its history holds 100,000 scans. 52 % of the actions come
with a cookie older than 5 minutes, so that the API renews the sign-in at the stand-in for Cognito.

**The load** (`scripts/load_test.py`) comes at random moments (Poisson), drawn before the step from a recorded seed. The
requests go out at these moments, whether or not earlier answers have come, and every time counts from the planned moment.

**The stack** (`compose.load.yml`, `scripts/load.sh`): every container has a limit of processor and memory. The API has 2 GB and
0.5 or 1.0 processors, the detector 1 GB and two processors, the database one.

## The rule

A **step** is 150 s at one rate; the first 30 s don't count. It has **passed** when all of this is true:

- at least 95 % of the scans were answered whole within 1.0 s; a failed scan counts as a slow one;
- at most 0.5 % of the actions failed: any status but 200, a history that is unavailable, or no whole answer within 10 s;
- the API's container was healthy all the time and never restarted.

A step is **valid**, which is decided before anybody looks at its times, when the generator handed at least 99 % of the
actions out within 50 ms of their moment (waiting for a free thread afterwards is part of the answer's time, not of this);
other programs on the machine took at most 0.5 processors over the step, and never more than a whole one for a minute; the
detector took less than 2 processors, the database less than 1, the stand-in for Cognito, the cache and the generator less than
0.5 each; and none of these helpers was held back by its limit in more than 5 % of its periods of 0.1 s. Only periods in which
the container did something count, and a quiet helper has few: one of them can be more than 1 %, and it delays an answer by
less than 0.1 s. A step that isn't valid is repeated once. If it isn't valid again, the run is void, and
is repeated once at the end of the night. What is void then waits for one more night, with the same rule.

**Rates**, in actions a second; four rows are a factor of 1.7:
4.0 4.6 5.2 6.0 6.8 7.8 8.9 10.1 11.6 13.2 15.1 17.2 19.7 22.4 25.6 29.3 33.4 38.1 43.6 49.7 56.8 64.9 74.1 84.6 96.6.

**A run** begins with a new container of the API and a warm-up of 6,000 actions at its first rate, 10 minutes at most. Then
it goes up the rates. A step that failed is repeated once, with the same moments and mails; the second failure ends the run,
and the **maximum** is the last rate that passed. If the first rate fails twice, the run goes down until one passes. On the
failed step the API must have used at least 80 % of its processor limit; otherwise something else was the limit, and the
whole test stops.

**The order.** First a rehearsal with half a processor: 4 actions a second must pass and 96.6 must not, otherwise nothing else
begins. One pilot for each size (3 minutes of warm-up, then a minute at every second rate until the first failure) only sets
the first rate of the runs: two rows below the last one that passed. If the stand-in for Cognito takes more than half a
processor there or is held back by its limit, 26 % of the actions renew the sign-in in all later runs, and the results say so.
Then six runs: ½, 1, 1, ½, ½, 1 processors, three pairs, each pair with its own seed. At last half an hour with half a
processor at 60 % of the median of its three maxima.

**Half against one.** In each pair, how many rows further did the whole processor get? The median decides: 5 or more: it
carries at least 1.7 times as much. 3 or fewer: less than that. Exactly 4: not clear, somewhere between 1.49 and 1.94 times. It
is also not clear when the pairs differ by more than 2 rows, or when fewer than three pairs are valid. No pairs are added.
A run that passes the last rate has a maximum of "at least 96.6", and its pair a difference of "at least N rows": 5 or more is
an answer, fewer is not clear.

Biases known beforehand: the hard processor limit of the local containers holds a small copy back more often than Fargate
does, so the factor measured here is rather too high. The API talks to the database and to the stand-in for Cognito without
TLS here, which saves it work, so the number of people is rather too high as well.

## Results

Not run yet.
