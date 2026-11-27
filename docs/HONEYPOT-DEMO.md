# A two-minute evidence walkthrough

Start the portable Windows lab or `python -m lab.run --open-browser`. The default
run performs 15 real SSH interactions. This is a reference Paramiko sensor that
emits the Cowrie event schema; do not present it as the official Cowrie runtime.

1. **Show the queue.** Identify the 15 sessions, nine medium/high-priority leads
   and three connection-only controls. Explain that one rejected login stays low.
2. **Filter to Commands submitted.** Open a session. Show the accepted login and
   three submitted commands, plus the explanation and limitations.
3. **Inspect the `id` command event.** Show the exact sensor record, SHA-256,
   collection time and file byte offset. Download the original JSON if needed.
4. **Record a conclusion.** Add a note identifying the supporting events and
   remaining uncertainty; change the status to Investigating.
5. **Export a Polish report.** Show the session outcome, original event hashes,
   analyst note and source coverage counters. Download exact JSONL separately.
6. **Show measurements and architecture.** The local lab matched 15/15 declared
   outcomes; that does not establish real-world detection accuracy. HTTP controls
   are outside the SSH sensor and are not counted as true negatives.

An additional portable-runtime check passed 50/50 outcomes from an unrelated
directory with Python removed from PATH. Official Cowrie's separate Docker
runtime remains unverified on the development host because its engine was not
available. The local lab has no public exposure and executes no host commands.

![Actual session investigation interface](assets/honeypot-session.jpg)

The generated 25-second MP4 is a captioned walkthrough of screenshots from this
actual UI test. It is not a continuous screen recording. To record a live demo,
follow these steps in your chosen screen recorder and narrate the actual run.

## Publish the concrete result

Push the source commit first. GitHub Actions is configured to run the regression
suite, the real SSH lab, and a separate Windows portable build. Verify the actual
CI result after pushing; local testing is not a substitute for that result.

Attach the portable ZIP to a GitHub release so a reviewer can run it without
Python. GitHub's automatic source-code ZIP does not include `NetGuard.exe`.
Include a link to the quick-start, architecture, measured validation and demo.
Do not attach your runtime database, private sensor logs or host keys. Only the
controlled lab's summarized metrics and screenshot are tracked in this project.
