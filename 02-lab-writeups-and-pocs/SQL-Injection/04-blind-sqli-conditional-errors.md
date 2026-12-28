# Blind SQLi (Conditional Errors) — PortSwigger Lab Writeup

Second blind SQLi lab, and this one actually had a real bug I had to chase down — not just slow/annoying like the last one, but a genuine "wait, why is literally everything returning the same result" moment. More satisfying to solve because of that.

**Lab:** [Blind SQL injection with conditional errors](https://portswigger.net/web-security/sql-injection/blind/lab-conditional-errors)
**Difficulty:** Practitioner
**Status:** Solved ✅

---

## The setup

Same `TrackingId` cookie pattern as the last lab, but this time the app behaves **identically** no matter what you inject — no "Welcome back" message, nothing visibly different. The `'1'='1'` vs `'1'='2'` trick that worked last time does literally nothing here.

So the signal has to come from somewhere else: **forcing the database to error out, but only when my condition is true.**

## Step 1 — figure out what database this even is

First test:
```
TrackingId=xyz'||(SELECT '')||'
```
Still errors out. Tried again with a table name added:
```
TrackingId=xyz'||(SELECT '' FROM dual)||'
```
No error this time. `dual` is an Oracle-specific thing — every SELECT in Oracle has to name a table, even a throwaway one, and `dual` is the placeholder table built for exactly that. So: Oracle database confirmed, before I even got to the actual exploit.

## Step 2 — build the error oracle

```sql
' AND (SELECT CASE WHEN (1=2) THEN TO_CHAR(1/0) ELSE NULL END FROM dual)='a   → 200 OK
' AND (SELECT CASE WHEN (1=1) THEN TO_CHAR(1/0) ELSE NULL END FROM dual)='a   → 500 error
```

`CASE WHEN` is just SQL's if/else. True → tries to divide by zero → crashes → 500. False → returns nothing, page loads fine.

(Small Oracle quirk: you need `TO_CHAR(1/0)`, not plain `1/0`. Found this out from the cheat sheet after wasting a bit of time on plain division not behaving — Oracle wants the explicit cast inside the CASE.)

## Step 3 — the bug that actually made me stop and think

Built the character-testing query:
```sql
' AND (SELECT CASE WHEN SUBSTRING(password,1,1)='a' THEN TO_CHAR(1/0) ELSE NULL END FROM users)='a
```

Ran it through Intruder against every letter/number for position 1. **Every single one came back 500.** All 62 payloads. That's not possible if the logic is working — only one character should ever match.

Took a second to realize what was happening: the subquery `FROM users` with no filter checks the condition against *every row* in the table. Since there's more than one user, Oracle throws its own separate error — "single-row subquery returns more than one row" — and that error looks identical to my intentional division-by-zero error from Burp's point of view (both just show up as 500). So literally every payload "looked true" because the query was broken before it even got to check my actual condition.

Fix: scope it to exactly one row.
```sql
' AND (SELECT CASE WHEN SUBSTR(password,1,1)='a' THEN TO_CHAR(1/0) ELSE NULL END FROM users WHERE username='administrator')='a
```

There was actually a second bug too: I had written `SUBSTRING()`, but Oracle only has `SUBSTR()`. That alone would give a 500 on every payload, so both problems had to be fixed before the results made sense.

After the fix: clean mix of 200s and one 500 per position, exactly what I expected.

## Final password

```
ez469v4r228sswq2ak8r
```

20 characters, pulled with Intruder sorting by **status code** this time instead of response length.

## What actually slowed me down (being honest)

- Didn't realize Oracle needed `TO_CHAR()` around the division until I checked the official cheat sheet — plain `1/0` wasn't behaving the way the lab's intro text implied
- The "every character returns 500" bug took a bit to diagnose — first instinct was "did I break the payload list" before realizing it was a query logic issue, not a Burp issue
- Good reminder that `SUBSTRING()` isn't universal — different databases genuinely use different function names for the same thing

## Why this matters

This technique matters specifically for apps where the conditional-response method (message appearing/disappearing) doesn't work because the app's output is truly identical regardless of input. Forcing an error gives you a signal even when the app's normal behavior gives you nothing. Also a good reminder that database-specific syntax isn't optional trivia — get it wrong and your whole attack silently fails or, worse, gives you false positives like it did here.

## Fix

Same core fix as any SQLi: parameterized queries, not string concatenation. Additionally, **don't let verbose database errors reach the user** — a generic "Something went wrong" page with no stack trace or error detail would have made this entire technique impossible, since the attacker needs to distinguish error from non-error in the first place.

---

*Part of my ongoing PortSwigger Web Security Academy run-through — see [repo root](../../) for other writeups.*
