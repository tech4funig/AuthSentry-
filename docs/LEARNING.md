# Learning notes

## Phase 0: planning
A **parser** turns text into events. **Rules** are fixed thresholds. An **Isolation Forest**
learns normal data and flags points that are easy to separate from it. **Data leakage** is test
information influencing the model, which makes results look too good.

1. **Why rules and ML?** Rules give clear evidence; ML may catch behaviour no rule describes.
2. **Precision or recall?** Precision: how many alarms were real. Recall: how many attacks were found.
3. **Why train on normal data only?** So unknown attacks can still look unusual.

## Phase 1: parser
The username is chosen by the attacker and written into the log. A **regular expression**
matched against the whole message, with a greedy username, takes the *last* `from IP`.

1. **What is log injection?** Attacker text in a log that is read as if the system wrote it.
2. **Why not split on the first `from`?** The username can contain `from 1.2.3.4`.
3. **Why reject ambiguous lines?** Blaming the wrong IP is worse than counting an unreadable line.

## Phase 2: generator
A **seed** makes random data repeatable. **Ground truth** is the list of what really happened.

1. **Why synthetic data?** It has labels and no private information.
2. **Main weakness?** It only contains behaviour its author imagined.
3. **Why documentation IPs?** They are reserved for examples, so no real host is named.

## Phase 3: rules
A **sliding window** counts events in the last N seconds. A lower threshold finds more attacks
and raises more false alarms.

1. **Brute force vs spraying?** Many passwords for one user, or few passwords for many users.
2. **How does slow brute force evade rules?** It stays under the count inside each window.
3. **Why show evidence?** An analyst must be able to check the alert.

## Phase 4: machine learning
**Features** are numbers describing a window. The forest splits them at random; outliers need
fewer splits. The **threshold** turns the score into yes or no.

1. **Why `log1p` on counts?** It compresses very large values and keeps zero at zero.
2. **What can Isolation Forest not do?** Say which attack it saw, or prove that unusual is bad.
3. **Why sign the model?** Loading joblib can execute code, so we load only files we signed.

## Phase 5: evaluation
**Validation** data chooses settings; **test** data measures once. **F1** is the harmonic mean
of precision and recall.

1. **Why not tune on the test set?** The score would no longer predict new data.
2. **Why count an attack once?** Otherwise many alerts for one attack look like many successes.
3. **Why can combining be worse?** A union adds the found attacks *and* the false alarms.

## Phases 6 and 7: reports and AI explanations
**Escaping** shows text as text instead of running it. **Prompt injection** is data that an LLM
reads as instructions. The safest defence is not to send that data.

1. **What can terminal escape codes do?** Clear the screen or hide lines from the analyst.
2. **Why can the LLM not change a verdict?** Its output is only printed, never read by the detectors.
3. **Why refuse redirects and remote URLs?** Alert data must stay on this machine.

## Phase 8: CI
**Continuous integration** runs lint and tests on every push.

1. **What does `ruff` do?** Finds likely mistakes and style problems without running the code.
2. **Why test two Python versions?** To check the version claim in `pyproject.toml`.
3. **Why `permissions: contents: read`?** Least privilege: the workflow only needs to read.
