# DECISIONS

One entry per plan change, and per choice between alternatives that affects the skill or the measurement.
Each entry: **decision**, **alternatives**, **reason**, **commit or pull request**.
New entries are added at the bottom.

---

## Decisions from Phase 1

### D1. Use 50 random tasks, split 20 practice / 30 test
- **Decision:** pick 50 of the 1000 CTI-VSP tasks at random with seed 42; the first 20 are practice (dev), the last 30 are test.
- **Alternatives:** all 1000 tasks; hand-picked tasks; a different split.
- **Reason:** random avoids choosing easy or hard tasks myself; the seed makes the pick reproducible; 50 tasks is realistic to run several times. The price is a small sample.
- **Commit:** `7b354a1` ("Prepare CVSS tasks and score agent answers").

### D2. Score with the benchmark's metric, invalid answers count as 10
- **Decision:** convert both vectors to a CVSS base score with the `cvss` library and report the mean absolute deviation (MAD). A missing or invalid answer counts as a gap of 10. I also report MAD over valid answers only.
- **Alternatives:** leave invalid answers out; count only exact matches.
- **Reason:** MAD is how CTIBench scores this task (paper, Section 4.2). The paper does not say how to handle invalid answers; counting them as 10 means skipping a task cannot help.
- **Commit:** `7b354a1`.

### D3. Take the last CVSS vector in the reply
- **Decision:** the scorer uses the last `CVSS:3.1/...` vector in the reply, and records whether it was alone on the final line.
- **Alternatives:** only accept a vector on the final line; take the first vector.
- **Reason:** agents explain first and answer at the end; this follows the benchmark's pipeline.
- **Commit:** `7b354a1`.

### D4. One skill, starting with SKILL.md only
- **Decision:** one skill folder, `cvss-v3-1-severity/`, with only `SKILL.md` at first.
- **Alternatives:** several skills; a reference file or a vector-checking script from the start.
- **Reason:** the task is one workflow; in the pilot the format was already correct, so a script would solve a problem I have not seen.
- **Commit:** [FILL IN NOW: the hash of the commit that added PLAN.md].

---

## Phase 2

### D5. Increase the number of tasks to 100: 20 practice, 80 test
- **Decision:** run `prepare_data.py` with 100 tasks and 20 practice tasks (seed 42 unchanged). The practice set stays at 20 tasks, and the test set grows from 30 to 80 tasks.
- **Alternatives:** keep 50 tasks; 80 tasks; all 1000 tasks.
- **Reason:** pitch feedback: increase the number of tasks, because with 30 test tasks a small difference may be chance. The test set matters most for the final comparison, so that is where the extra tasks go. All 1000 tasks would need too many runs: every scripted run counts against my Copilot allowance.
- **Pull request:** #1

### D6. Repeat the Ask-mode baseline in agent mode
- **Decision:** run both conditions, with and without the skill, in a mode where the agent can read files (agent mode). The run without the skill is repeated in that mode, including pilot task t001. The Ask-mode pilot stays in the repository as the Phase 1 pilot, but is not used in the results.
- **Alternatives:** keep the Ask-mode pilot as the baseline.
- **Reason:** pitch feedback: redo the run that was done in Ask mode. A skill can only load when the agent can read files, and a fair comparison needs the same mode in both conditions.
- **Pull request:** #1

### D7. Run tasks in separate Copilot CLI sessions
- **Decision:** use `runner.py` to run each task in a fresh folder outside the repository. Copy only the skill into the `with` condition, block URL access, and save each response and run detail as it finishes.
- **Alternatives:** run tasks by hand; reuse one folder or chat; save all answers only after the full batch.
- **Reason:** separate folders prevent files from one task or condition affecting another, and saving after each run makes interrupted batches easy to resume.
- **Pull request:** #2

### D8. Check the skill plugin before each batch
- **Decision:** stop the runner unless `mattpocock-skills` is disabled, then smoke-test it on t001 and t002 without the skill.
- **Alternatives:** allow the plugin to stay enabled; uninstall the plugin; skip the small test.
- **Reason:** the baseline should not be influenced by unrelated skills. Checking the plugin state avoids changing or removing the user's plugin, and the two-task run checks the runner before a larger batch.
- **Pull request:** #2

### D9. Add CVSS v3.1 severity skill (version 1)
- **Decision:** add one model-invoked skill with an evidence-based workflow, rules for all eight base metrics, and focused checks for PR and Scope.
- **Alternatives:** run without a skill; add a separate reference file or script; revise the skill before testing it.
- **Reason:** the skill activated in all 20 practice runs. Compared with the no-skill baseline, MAD changed from 0.91 to 0.83; exact matches changed from 10/20 to 9/20; score gaps improved on 5 tasks, worsened on 4, and stayed the same on 11. Metric accuracy changed: AV 20/20 to 18/20, AC 17/20 to 16/20, PR stayed 15/20, UI 19/20 to 18/20, Scope 16/20 to 18/20, C stayed 18/20, I 18/20 to 20/20, and A 18/20 to 20/20. All answers were valid.
- **Pull request:** #4

### D11. Freeze skill version 1
- **Decision:** keep `cvss-v3-1-severity` version 1 unchanged for the held-out test-set comparison.
- **Alternatives:** revise the skill further using the practice results; run more practice rounds before freezing.
- **Reason:** preserve the tested candidate and avoid further tuning on practice tasks before measuring on the test set.
- **Pull request:** pending

<!-- Template for a new entry (this comment does not show on GitHub):

### D#. Short title
- **Decision:**
- **Alternatives:**
- **Reason:**
- **Pull request:** #

For a skill change, also note its effect on the practice tasks,
for example "MAD 1.40 → 1.10, PR correct 11/20 → 15/20".
-->
