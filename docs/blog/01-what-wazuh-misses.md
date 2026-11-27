# I Replayed 869 Real Attack Steps Against Wazuh. It Raised a Serious Alert for 7% of Them.

*Part 1 of a series on building RuleLens, an open-source tool that finds the gaps in a Wazuh ruleset and proposes rules to close them.*

---

Most SIEM discussions are about collecting more data. But when I measured what Wazuh actually does with the data it already has, the biggest problem wasn't missing logs. It was missing **rules**.

This post covers how I measured it, what I found, and why it led me to build [RuleLens](https://github.com/caglaygmr/rulelens).

## The question

Wazuh evaluates every incoming log against a tree of XML rules. If a rule matches with a high enough level, you get an alert. If not, the event is silently discarded.

So for any given attack, there are only a few possible outcomes:

1. The attack leaves traces in a log that Wazuh reads, and **a rule fires**. 🎉
2. The attack leaves traces in a log that Wazuh reads, and **no rule fires**. That's a *rule gap*.
3. The attack leaves traces only in places Wazuh never sees. That's a *collection gap*.
4. The attack leaves no trace on the host at all. That's a job for the network IDS.

I wanted to know how often each one happens, broken down by MITRE ATT&CK technique.

## The data: CAM-LDS

You can't answer this question with a toy lab and three attacks. You need many different techniques, ground-truth labels, *and* the SIEM's actual reaction.

[CAM-LDS](https://zenodo.org/records/18861762) (Cyber Attack Manifestations Log Data Set) from the Austrian Institute of Technology, published in 2026, has exactly that:

- **869 labeled attack steps** across 7 multi-stage scenarios, covering **97 MITRE ATT&CK technique IDs** in 13 tactics: exploits, PwnKit, rootkits, hydra brute force, reverse shells, SSH key persistence, ransomware, Docker escape, and more
- For every step: the logs it produced on each host, the technique label, and **the Wazuh alerts generated during that step**
- CC BY 4.0 licensed

One practical note: the dataset is 7.4 GB. A zip file keeps its table of contents at the *end* of the file, so with HTTP Range requests you can read just that index (a few MB) and then fetch only the files you need. I pulled the 883 attack steps for ~35 MB instead of downloading gigabytes.

## Classifying each step

For each attack step I checked:

- **Did Wazuh produce a host-based alert at level ≥ 7?** I excluded Suricata (network IDS) alerts and Wazuh's own internal messages. This turned out to matter. My first naive count included alerts like rule 203, *"Agent event queue is full"* (level 9). That's Wazuh complaining about itself, not detecting an attack, and it inflated my first estimate from 7% to 10%.
- **Which hosts had a Wazuh agent, and which files did it read?** I derived this from the alerts themselves (`agent.name` and `location`).
- **Where did the attack leave traces?**

## The results

Out of 869 steps, **637 left traces on a target host**. Of those:

- ✅ **46 steps (7%)** produced a level ≥ 7 alert
- 🟡 **117 steps (18%)** produced only low-level alerts (3–6), the kind nobody looks at
- ❌ **296 steps (46%)** left traces in a log Wazuh *was already reading*, and **no rule fired**
- 👁️ **178 steps (28%)** left traces only on hosts without a Wazuh agent

At the technique level: **88 of the 95 techniques** that left host traces **never** triggered a level ≥ 7 alert in any step.

Nearly all the detections come from one place: **Reconnaissance**, where noisy web scanners like Nikto and ffuf trigger "multiple 400 errors from the same IP" rules (36 of 75 steps). After the attacker gets in, Wazuh goes almost completely quiet:

- **Initial Access:** 0 of 37 steps detected
- **Execution:** 0 of 230
- **Privilege Escalation:** 0 of 36
- **Credential Access:** 0 of 33
- **Discovery:** 0 of 188

Some examples of techniques that only hit **rule gaps** (logs reached Wazuh, nothing fired):

- **T1110.001 Password Guessing** (hydra brute force)
- **T1068 Exploitation for Privilege Escalation**
- **T1014 Rootkit**
- **T1098.004 SSH Authorized Keys** (persistence)
- **T1053.003 Cron** (persistence)

## Two findings I didn't expect

**1. Most hosts weren't monitored at all.** Only **2 of the 8 hosts** the attackers touched had a Wazuh agent. All 12 ransomware steps (T1486) and all 6 data destruction steps (T1485) happened on a file server without one. No ruleset can fix that. It's a reminder that "we have a SIEM" and "we can see the attack" are different statements.

**2. Under heavy load, Wazuh drops events.** In 54 steps the agent reported *"event queue is full."* During one Nikto scan, roughly **195,000 web requests were never processed**. An attacker who knows this could run a noisy scan as cover for the real attack.

## The caveat that matters

These numbers describe **the Wazuh setup in the CAM-LDS testbed**: its ruleset version, its auditd configuration, and which files and hosts it monitored. A well-tuned production deployment will do better. The 7% figure is not "Wazuh's detection rate."

But the shape of the result is the point. Even where the logs *were* collected, **296 attack steps produced evidence that the default ruleset simply had no rule for.** The data was there. The rules weren't.

## Why this is hard to fix by hand

- The default ruleset has hundreds of rules, and there's no map from rules to the techniques they cover.
- You usually only discover a gap after an incident, by digging through logs after the fact.
- Every new rule risks more noise, in a system that already drops events under load.

## What I'm building: RuleLens

[RuleLens](https://github.com/caglaygmr/rulelens) turns this into a repeatable process:

1. **A Wazuh rule engine in Python.** It runs the real Wazuh decoders and rules *without installing Wazuh*. To trust its output, I validated it against CAM-LDS's real Wazuh alerts: it picks the same rule as Wazuh for **~89% of log lines** (auth 94%, Apache error 92%, Apache access 88%). Getting there meant reverse-engineering some undocumented behavior: OS_Regex quantifiers never backtrack, repeated `<match>` tags are concatenated, frequency rules fire two events late and reset after firing, and sibling rules are tried level-0 first.
2. **A coverage report** like the one above, for any ruleset.
3. **(Next)** An ML model that scores how risky each uncovered event is, trained on labeled attack and normal traffic, so the gaps can be prioritized.
4. **(Next)** A rule generator that proposes Wazuh XML rules for those gaps, then validates them through the engine before a human approves them.

The ML model can say *"this looks like privilege escalation"*, but it can't write a rule. So the plan is to let an interpretable model, a decision tree, turn its findings into conditions that map directly onto Wazuh's `<match>`, `<field>` and `frequency` syntax.

In the next post: closing the gaps. Which rules would have caught these attacks, and how many false positives do they cost on normal traffic?

---

*The code, the full coverage report and the validation scripts are on [GitHub](https://github.com/caglaygmr/rulelens). Feedback, especially from people running Wazuh in production, is very welcome.*

*Data: M. Landauer, W. Hotwagner, T. Boenke, F. Skopik, M. Wurzenberger. "CAM-LDS: Cyber Attack Manifestations for Automatic Interpretation of System Logs and Security Alerts." International Journal of Information Security, 25(5), 2026. Dataset licensed under CC BY 4.0.*
