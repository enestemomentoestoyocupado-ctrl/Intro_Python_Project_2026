---
name: cvss-v3-1-severity
description: >-
  Use when asked to rate a vulnerability or CVE with CVSS v3.1 from its description and to produce a CVSS v3.1 vector string. Guides the agent to extract evidence from the description, decide each base metric (AV, AC, PR, UI, S, C, I, A) in order, and finish with one valid vector on the final line. Not for explaining a CVE in general or for other CVSS versions.
---

# CVSS v3.1 severity

## Workflow

1. Extract the evidence stated in the supplied vulnerability description.
2. Decide Attack Vector, Attack Complexity, Privileges Required, and User Interaction.
3. Decide Scope.
4. Decide Confidentiality, Integrity, and Availability from the impact supported by the description. Score the increase caused by exploitation, not access the attacker already had or further actions that are not established.
5. Assemble one vector with `CVSS:3.1` and all eight base metrics in this order: AV, AC, PR, UI, S, C, I, A. Check that each value is allowed for its metric.
6. Give brief reasoning for non-obvious choices, state any material assumption, and put exactly one vector alone on the final line. When evidence is incomplete, choose the best-supported value and state the assumption.

## Base metric rules

- **Attack Vector (AV):** Network when the attack reaches the vulnerable component over a network; Adjacent when access is limited to a physically or logically neighboring or restricted network; Local when exploitation is not network-bound and requires local access or user handling of content; Physical when the attacker must physically touch or manipulate the component.
- **Attack Complexity (AC):** Low when success is repeatable without special conditions outside the attacker's control; High when success depends on overcoming such a condition, such as reliably winning a race or placing oneself in a network path. Assume a reasonable vulnerable configuration.
- **Privileges Required (PR):** Judge the access the attacker must have before exploitation: None requires no prior authorization, Low requires basic user capabilities, and High requires significant or administrative control of the vulnerable component. Check this separately from what exploitation achieves: missing login details alone do not prove None, and the post-exploitation impact does not establish the required prior privilege. Authentication by itself does not distinguish Low from High.
- **User Interaction (UI):** None when no other user or user-initiated process must act; Required when successful exploitation depends on such action.
- **Scope (S):** Unchanged when impact stays within the same security authority as the vulnerable component; Changed when exploitation crosses into resources governed by another security authority.
- **Confidentiality (C):** None when no information is exposed; Low for limited disclosure without a direct serious consequence; High for total disclosure or disclosure with a direct serious consequence.
- **Integrity (I):** None when no data or protection is altered; Low for limited alteration without a direct serious consequence; High for total loss of integrity or alteration with a direct serious consequence.
- **Availability (A):** None when operation is unaffected; Low for degraded performance or interruptions without a direct serious consequence; High for full denial or another direct serious consequence. Judge service operation, not merely whether data is available.

These rules paraphrase the [official CVSS v3.1 Specification Document](https://www.first.org/cvss/v3.1/specification-document).

## Checks before answering

These checks target the most common mistakes.

**Privileges Required**
- Count only the access the attacker needs on the vulnerable system *before* the attack. What the attack achieves afterwards (for example root access) is impact, not PR.
- The attacker's role in the scenario (for example controlling a malicious server, issuer or file, or sending crafted data) is not a privilege on the target.
- Do not invent requirements the description does not state.
- "Authenticated" or "logged-in user" means at least Low. Choose High only if an administrator or privileged account is needed.
- If the description says nothing about access, judge from the kind of function attacked: a feature normally used only after login (for example a management or settings page) suggests Low; input open to anyone suggests None. State this assumption.

**Scope**
- Choose Changed only if the description shows that the attack affects a component beyond the vulnerable component's own security authority (for example escaping a sandbox or virtual machine, or reaching another system). Otherwise choose Unchanged.
