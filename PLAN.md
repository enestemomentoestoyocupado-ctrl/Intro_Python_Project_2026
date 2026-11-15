# PLAN: A skill for CVSS severity prediction (CTIBench, CTI-VSP)

**Benchmark:** CTIBench, task CTI-VSP (vulnerability severity prediction)
**Team:** s4390202, working alone
**Repository:** https://github.com/enestemomentoestoyocupado-ctrl/Intro_Python_Project_2026

---

## 1. Benchmark

### Worked example (task t001, a practice task)
- **What the agent receives:** a prompt with instructions to calculate the CVSS v3.1 base metrics, the allowed values for each metric (AV, AC, PR, UI, S, C, I, A), an example of the answer format, and the CVE description. It does not receive the CVE number, the URL or the answer.
  - For t001 the description is: "Code-projects Simple School Managment System 1.0 allows SQL Injection via the 'id' parameter at "School/sub_delete.php?id=5.""
- **Correct answer (hidden from the agent):** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`, which has a base score of 8.8.
- **How the benchmark checks an answer:** the agent's vector and the correct vector are each converted into a CVSS v3.1 base score from 0 to 10 with the Python `cvss` library (CTIBench paper, Section 4.2). The benchmark reports the mean absolute deviation (MAD) between the two scores, where lower is better and 0 is perfect. Converting with a library means arithmetic errors by the model do not count, only its judgement of the vulnerability.
- **Invalid answers:** the CTIBench paper does not say how unreadable answers are handled. A later report on a model evaluated with CTIBench counts them as the maximum error of 10. I do the same, so skipping a hard task cannot help, and I also report MAD over valid answers only.

### Pilot run
- **Setup:** GitHub Copilot in VS Code, model GPT-6 Luna (chosen by Auto; see section 5), Ask mode, a new chat, in a clean folder holding only the task text, no skill.
- **Result:** the reply took 15 seconds. The agent's vector was `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (score 9.8). Seven of eight metrics matched; only PR differed (agent: None, correct: Low). Score difference 1.0. The format was correct: one vector alone on the final line, and the scorer read it as valid.
- **Observation:** the agent justified PR:N by saying the description does not mention authentication or privileges. The description may simply not contain that information.
- **Limits of this pilot:** one task, one run, Ask mode (see section 4).

### Validity: what could make a high score misleading?
1. **The prompt contains an example vector.** In the full file, 203 of 1000 correct answers (20.3%) equal that example. In the sample of 50, 5 do. An agent that always copies the example gets 5/50 exact matches and an average difference of 2.65 (practice 2.89, test 2.49). So I report this lazy baseline next to every result.
2. **Public data.** CVE descriptions and scores are public, so a model may have seen them or could look them up. I block lookups in the setup (section 4).
3. **The correct answer is NVD's judgement, not ground truth.** Some metrics, such as PR, may not be inferable from the description alone, as in the pilot. This limits the best possible score.
4. **Small sample.** 50 tasks (20 practice, 30 test) means small score differences may be chance.
5. **Extraction rule.** Which vector counts when a reply contains several? I use the last `CVSS:3.1` vector in the reply, as the benchmark's pipeline does, and also record whether it was alone on the final line.
6. **Auto model selection.** The model can vary between runs (section 5).
7. **Duplicate prompts.** The full file has 8 prompts that appear twice (same answer each time). I checked the 50 tasks: no prompt appears twice, so no task is repeated across practice and test.

---

## 2. Scope

- **Subset:** 50 tasks picked at random from the 1000 in `cti-vsp.tsv` with a fixed seed (42), then split into 20 practice (dev) and 30 test tasks. Ids t001 to t050 are assigned after the random pick, so they do not reveal the original order.
- **Rationale:** a random pick means I do not choose easy or hard tasks myself, and the fixed seed lets anyone reproduce the same 50. Fifty tasks is enough to see error patterns per metric and small enough to run by hand several times (one task took 15 seconds). The 20/30 split gives the practice set enough tasks to find recurring mistakes and leaves the larger part for the final measurement. The price is a small sample, which I state as a limitation.
- **Left out:** the other 950 tasks, because running them by hand is not realistic. Also the other CTIBench tasks (such as multiple-choice questions and attack-technique extraction), because the brief uses only the CVSS vector task.
- **Runtime:** one pilot task took 15 seconds. At that speed 50 tasks take about 12 minutes of agent time per condition, plus time to paste and save each reply. That is a single measurement, so the real figure may differ. I will update it from the practice rounds in Phase 2.

---

## 3. Skill design

### Added value
- A repeatable, evidence-based method for all eight CVSS v3.1 base metrics, based on the public CVSS rules.
- It does not give the agent new knowledge (the model already knows CVSS). It adds a fixed order of steps, a focused check on privileges required, and one consistent way to handle ambiguity. Whether this improves the score is what the experiment measures.
- The practice-task results show which metrics the agent gets wrong, and I add targeted checks only there. PR is an initial suspect (one pilot task), not an assumption.
- The skill never contains answers or task-specific information.

### Procedure
1. Extract evidence from the supplied CVE description.
2. Decide AV, AC, PR and UI. For PR, identify the privileges the attacker needs before exploiting; keep that separate from attack complexity and from what the attack does afterwards. A missing login detail is not proof of PR:N.
3. Decide Scope.
4. Decide C, I and A.
5. Assemble one vector and check it by reading: it starts with `CVSS:3.1`, has all eight parts in order, and each value is allowed.
6. Reply with brief reasoning for non-obvious choices, flag any material assumption, and put exactly one vector alone on the final line. If the description does not settle a metric, make one best-supported choice (never list alternatives).

### Trigger
- Use for requests to rate a CVE or vulnerability with CVSS v3.1 and produce a vector. Do not use for general CVE explanations or other CVSS versions.
- The trigger is the skill's `description` text (max 1024 characters), written with the words of the task prompt. Draft:
  > Use when asked to rate a vulnerability or CVE with CVSS v3.1 from its description and to produce a CVSS v3.1 vector string. Guides the agent to extract evidence from the description, decide each base metric (AV, AC, PR, UI, S, C, I, A) in order, and finish with one valid vector on the final line. Not for explaining a CVE in general or for other CVSS versions.
- Installing a skill does not guarantee the agent selects it. Before the measured runs I test activation with a practice task in a fresh chat and check the chat's tool activity for the agent reading the skill, and I check this in every with-skill run. VS Code has no dedicated "skill used" indicator that I know of, so this check is manual.

### Structure
```
cvss-v3-1-severity/
└── SKILL.md      the workflow above plus the short public rules for each metric
```
- No script and no reference file at first. A reference file is added only if it clearly improves clarity or maintainability; a script only if the practice results show a format problem. Any change is recorded in DECISIONS.md.
- Nothing in the folder contains correct answers.

### Multiple skills
One skill, because the task is one bounded workflow.

---

## 4. Evaluation

- **Comparison:** the same tasks, in the same clean folder, with the same model setting, in the same mode (Agent mode, because skills rely on the agent reading files), each task in a new chat so earlier answers cannot influence later ones. The only difference is whether the skill folder is present. No web or URL tools in either condition. The runs are done relatively close in time. My pilot however ran in Ask mode, so I will repeat the baseline in Agent mode in Phase 2. Before each condition I will check, through the skills list in VS Code (Chat: Open Customizations, Skills page), that no other skills are active.
- **Development and test split:** seed 42 picks the tasks, the first 20 are practice and the last 30 are test. I improve the skill using the practice tasks only, in two or three rounds, using per-metric errors. The 30 test tasks are used once, at the end, for the final with-vs-without measurement.
- **Metrics:** (1) mean absolute deviation of the base score, with invalid or missing answers counted as 10 (main, lower is better), (2) the same over valid answers only, (3) exact vector match rate, (4) number of invalid answers, (5) accuracy per metric (to be added to the scorer in Phase 2), (6) the lazy baseline (always the example vector, MAD 2.65) for reference. These follow how CTIBench scores this task, and the per-metric view shows where the skill helps.
- **Answer isolation:** the task files contain only `id` and `prompt` (checked: no gold URL and no CVE number from the gold file appears in them). The answers live in `private/gold.jsonl`, and the scorer reads them. The agent works in a clean folder outside the repository, containing only the task text (and the skill, in the with-skill condition). The skill and its files contain no answers. Two runs of the preparation script give identical files. The ban on outside lookups is enforced by the setup (no web tools), not only by an instruction in the skill.

---

## 5. Tools and teamwork

- **Agent and model:** GitHub Copilot in VS Code, model GPT-6 Luna, selected by Auto. On the free plan that I use, Auto is the only model option, so I cannot choose a model. I record the model for each answer by hovering over the reply in the chat.
- **Batch execution:**
  - *What is done so far:* I ran the pilot task by hand. I pasted the task text into a new chat, copied the full reply, saved it as one line with `id` and `response` in `answers/pilot.jsonl`, and marked it with `score.py`. I also checked that the GitHub Copilot CLI is installed (version 1.0.109) and that I am signed in to GitHub.
  - *What I have not done yet:* I have not run any task through the CLI, so I do not know whether it works on my plan, or which model it uses. That model could be different from the one in the VS Code chat.
  - *What I plan to do:* in Phase 2 I will first try one practice task with the CLI. If it works and I can record the model, I will use it to run all tasks of a condition with one script and save the replies in the same format as the pilot. If it does not work, I will run the 50 tasks per condition by hand, as in the pilot.
- **Version control:**
  - All work is in one private GitHub repository. I commit my work with messages that say what changed and why, and push it to GitHub. Collaborators: `rafaelcunha2013`, `magdapyznarska`, `jarod-2134`.
  - In Phase 2 I will build the skill on a separate branch, so that the main version (data preparation, scorer, plan) stays unchanged while I test and revise the skill on the practice tasks. When the practice rounds are finished, I merge the branch into main and run the final measurement from main. Each revision of the skill is a commit, and the reason for each change goes in DECISIONS.md.
- **Division of work:** I work alone, so I own every part: data preparation, scorer, skill design, runs, analysis, the report and the presentation.

---

## Sources
- Alam, Bhusal, Nguyen, Rastogi. *CTIBench: A Benchmark for Evaluating LLMs in Cyber Threat Intelligence.* NeurIPS 2024 Datasets and Benchmarks Track. Paper: https://arxiv.org/pdf/2406.07599 (Section 4.2). Repository: https://github.com/maveryn/cti-bench
- Llama-3.1-FoundationAI-SecurityLLM-8B-Instruct Technical Report (counts malformed CTIBench-VSP answers as 10): https://arxiv.org/pdf/2508.01059
- GitHub changelog, *Changes to model selection for Free and Student plans* (24 June 2026): https://github.blog/changelog/2026-06-24-changes-to-model-selection-for-free-and-student-plans
- VS Code docs, *Use Agent Skills in VS Code*: https://code.visualstudio.com/docs/copilot/customization/agent-skills
- GitHub Docs, *Running GitHub Copilot CLI programmatically*: https://docs.github.com/en/copilot/how-tos/copilot-cli/automate-copilot-cli/run-cli-programmatically
- Matt Pocock, grill-me skill: https://github.com/mattpocock/skills
