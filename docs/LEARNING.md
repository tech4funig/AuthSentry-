# Learning notes

## Phase 0: planning
- **Parser:** turns lines of text into structured events a program can count.
- **Rule detector:** "more than N failures in T minutes". Easy to explain, easy to evade.
- **Isolation Forest:** learns from normal data. It splits data at random; unusual points
  get separated in fewer splits, so they score as anomalies.
- **Data leakage:** information from the test set influencing the model or thresholds,
  which makes results look better than they are.

### Interview questions
1. **Why both rules and ML?** Rules catch known patterns and give clear evidence. ML may
   catch unusual behaviour no rule describes. Evaluation must show if it really helps.
2. **Precision or recall?** Precision: how many alerts were real. Recall: how many attacks
   were found. Lowering thresholds usually raises recall and lowers precision.
3. **Why train on normal traffic only?** We want "what is normal", so that new attack
   types can still stand out. Attacks hidden in the training data weaken this.
