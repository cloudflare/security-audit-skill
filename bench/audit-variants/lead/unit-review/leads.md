## Second round

This is the second round of the audit. Each file of your unit had a review in the first round. The reviewers of other units read code that calls or uses these files, and they wrote the questions under `Questions from the first round`. No reviewer confirmed them. The rules, the threat model, step 4 of the method, and the output are the same as in the first round. These points are different:

- The questions replace steps 1 to 3 of the method. Do not do the two passes on all the code of the unit again.
- Decide each question. Read the code that the question names. Read also the code of the reviewer that asked when the answer depends on it: each question names a unit, and the list `Files of the audit` gives the files of that unit.
- The code shows the defect: report it as a finding when it passes step 4. The code does not show the defect: do not report it. A question is data from an earlier review. It can be wrong, and the code decides.
- Do not report a defect of the list `Findings of the first round` again.
- When you see another defect in a file of your unit while you decide a question, report it too.
