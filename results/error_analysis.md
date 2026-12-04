# Analysis of the 23 worsened test tasks

These are log-based hypotheses, not proof of causation. Each task is assigned to one primary cause below, even where multiple metrics changed. Metric values are shown as `without skill -> with skill`.

| Task | Metrics changed | Likely cause from the log |
|---|---|---|
| t025 | AV N -> L | The with-skill answer focused on the victim building the malicious Dockerfile and treated exploitation as local, overlooking the remotely supplied frontend. |
| t028 | PR L -> H, I L -> N | It assumed Flow Builder configuration requires administrator privileges and dropped Integrity because the description did not specify resulting changes. |
| t029 | PR N -> L, C H -> N, I H -> N | It inferred authentication from the parental-settings function and treated disclosure and modification as unsupported. |
| t032 | S C -> U, C L -> H, I L -> H, A N -> H | It treated privilege escalation as staying within the CMS while assuming it enabled broad administrative impacts. |
| t034 | PR L -> N, I L -> N | It chose None because authentication was not described and removed the limited integrity impact from its baseline answer. |
| t039 | S U -> C | It treated escalation from regular-user to higher local privileges as crossing a security-authority boundary. |
| t044 | S C -> U | It corrected Scope, but left Availability at None; that remaining error made the CVSS score gap larger despite the Scope correction. |
| t047 | C L -> N, I L -> N, A L -> N | It treated the missing-authorization description as giving no impact evidence, losing the closer Integrity estimate from the baseline. |
| t050 | C N -> L, A H -> L | It interpreted the out-of-bounds read as limited disclosure and interruption rather than the high availability impact in the correct vector. |
| t057 | PR N -> L | It assumed the router configuration function requires authentication, although the log acknowledges that the description does not say so. |
| t061 | PR N -> L, C H -> N, I H -> L, A H -> N | It inferred a login requirement from the Upload Material menu and limited impacts to what the description explicitly established. |
| t063 | UI R -> N | It reasoned that the app was already running locally, so no additional user action was needed. |
| t066 | AV A -> N, S C -> U, C N -> H, I N -> H | It corrected AV and Scope but inferred complete disclosure and modification from default-admin access. |
| t067 | AC H -> L, C L -> N | It treated handwritten IR as an attacker-controlled input rather than a complexity condition, and found no supported disclosure impact. |
| t070 | AV N -> L, UI N -> R | It treated the library function as local and assumed a victim or process must handle input to trigger it. |
| t079 | AC L -> H, PR N -> L | It assumed network interception required a high-complexity position and that the Server Config interface required a basic account. |
| t081 | PR N -> L, A H -> N | It inferred login from the `/admin/` path and removed Availability because service disruption was not stated. |
| t082 | AV A -> N, PR N -> H, S C -> U | It read the use of default administrator credentials as requiring High privileges, while also correcting AV and Scope. |
| t085 | C H -> L | It described the local information disclosure as limited, lowering Confidentiality. |
| t088 | PR L -> N | It assumed an unauthenticated attacker because the stored-XSS description did not state who could add the payload. |
| t091 | A H -> N | It set Availability to None because service disruption was not explicit in the description. |
| t093 | C H -> L, I H -> L, A H -> N | It treated the endpoint effects as unspecified and therefore assumed limited data access and no service disruption. |
| t096 | S C -> U | It chose Unchanged because the description did not explicitly identify a cross-authority impact. |

## Primary-cause groups

Each task is counted once; secondary causes may also apply.

| Primary cause | Count | Tasks |
|---|---:|---|
| PR inferred as Low | 5 | t029, t057, t061, t079, t081 |
| Other PR reclassifications | 4 | t028, t034, t082, t088 |
| Impact/complexity reassessment | 7 | t047, t050, t066, t067, t085, t091, t093 |
| AV/UI path assumptions | 3 | t025, t063, t070 |
| Scope-boundary reasoning | 3 | t032, t039, t096 |
| Score gap worsened despite a Scope correction | 1 | t044 |
| **Total** | **23** | |

## Example: t057

**Description excerpt:** A vulnerability in Tenda AC10U affects `saveParentControlInfo`; manipulating `deviceId/time/urls` causes a stack-based buffer overflow, and the attack can be initiated remotely.

**Without-skill answer:** PR:N ("No authentication requirement is indicated"); vector:

`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`

**With-skill answer:** PR:L ("The affected function appears to be an authenticated router configuration feature. This is an assumption because authentication is not explicitly stated"); vector:

`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`

**Correct answer:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` (base score 9.8).

The most likely trigger is this sentence in `skill/cvss-v3-1-severity/SKILL.md`:

> If the description says nothing about access, judge from the kind of function attacked: a feature normally used only after login (for example a management or settings page) suggests Low; input open to anyone suggests None. State this assumption.

The log explicitly applies that function-based assumption, even though the task only says the attack is remote.
