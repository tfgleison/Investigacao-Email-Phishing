# Phishing Email Investigation

[Versão em português](README.md)

You get an email saying your parcel was held and you must pay a R$ 67.69 fee within 2 hours to release the delivery. The link looks like it belongs to Correios, the Brazilian postal service. It is a scam, and this project shows how I proved it without clicking anything.

**What was done:** I investigated the message the way a SOC analyst would: preserved the evidence with a hash, analyzed content and headers, checked email authentication (SPF, DKIM and DMARC), examined the link without visiting it, extracted the indicators of compromise (IOCs) safely, and closed with a verdict and a recommended response.

**What I found:** phishing, with high confidence. Authentication failed all three checks, sender, reply-to and return-path sat on three different domains, and the link text imitated the official website while pointing to a fake domain.

**Why it matters:** this scam is real in Brazil, with the same lure and the same amount. Whoever clicks hands over personal data and pays the Pix transfer to the scammer. The project shows that legitimate email can be told apart from a scam with evidence, not guesswork, and that the investigation can be recorded so someone else can reproduce it.

## Why I created this project

After finishing the Google Cybersecurity Certificate, I wanted to turn study into practice and train the full phishing investigation workflow: preserve the evidence, analyze headers and authentication, examine the link without clicking, extract indicators safely and record a verdict someone else can reproduce.

## What I learned

A single signal does not close an investigation. The behavioral side explains why the victim clicks: urgency, a small amount and the expectation of receiving a parcel. The technical side shows why the message is not legitimate: mismatched domains, authentication without alignment and link text different from the real destination.

> **Transparency:** AI-assisted analysis, executed and validated by the author, evidence hash, running the script on his own machine, and checking its output against the header reading. The "What I validated myself" section in the report lists the checks I can explain without looking anything up.
>
> The analyzed sample is **simulated**, built for this lab, imitating the "delivery release fee" scam. All domains use `.example` and the IPs come from documentation ranges, no link is real and no personal data was used.

## Case summary

- Lure: urgent fee charge to release a supposedly held parcel.
- **Verdict:** phishing, high confidence.
- Key evidence: SPF `fail`, no DKIM and DMARC `fail`; sender, `Reply-To` and `Return-Path` on three different domains; link text imitating the official website while pointing to a lookalike domain; artificial urgency with a 2-hour deadline.
- Potential impact: personal data harvesting (name, CPF, address) and a R$ 67.69 Pix payment to the scammer's account, same lure, same amount and same brand as the real campaign identified by ESET in December 2026, which, in the sources consulted, uses fake pages and SMS; here the email vector is the lab scenario.

## Safe publication: defanging indicators

No indicator in this repository is clickable. Every domain, IP and URL was **defanged**, neutralized, before publication:

- `https` becomes `hxxps`, so the address does not turn into a link;
- dots in domains and IPs become `[.]`, as in `correios-taxa-regularizacao[.]example` and `203[.]0[.]113[.]45`;
- `parse_eml.py` prints its output already defanged, so even terminal screenshots are born safe to publish.

This is standard practice for security analysts sharing indicators: readers can identify and block the indicator, but nobody clicks the scammer's address by accident from the report, and the platform does not turn the indicator into a link. Since the sample is simulated (`.example` domains and documentation IPs), defanging here also demonstrates the procedure I would apply to a real case.

## How I investigated

1. Preservation: `.eml` copy of the sample and SHA-256 hash recorded in [`hashes.txt`](hashes.txt).
2. Content triage: urgency, generic greeting, small payment and link text vs. destination mismatch.
3. Headers: `From`, `Reply-To`, `Return-Path`, `Received` chain, `Message-ID` and `X-Mailer` analyzed field by field.
4. Authentication: SPF, DKIM and DMARC interpreted from `Authentication-Results`.
5. **Link**: URL extracted as text, defanged and decomposed, with no access to the page.
6. **IOCs**: indicators consolidated in a table and in [`iocs.csv`](iocs.csv), all defanged.
7. Recommended response: gateway blocking, search across other mailboxes, click verification, bank/Pix MED escalation if payment occurred, and a user advisory.
8. Automation: [`parse_eml.py`](parse_eml.py), a standard-library-only Python script, extracts headers, authentication and links with defang, without accessing any URL; its output was checked against the manual reading.

The full report (in Portuguese) is in [`relatorio-investigacao-phishing.md`](relatorio-investigacao-phishing.md).

## Skills developed

- Email header analysis: reading the route (`Received`), spotting divergence between display sender, `Reply-To` and `Return-Path`.
- Email authentication: practical interpretation of SPF, DKIM and DMARC and what each failure means.
- Safe link analysis: URL extraction and decomposition without access, lookalike domain recognition and indicator defanging.
- Evidence preservation: working on an `.eml` copy with a recorded SHA-256 hash.
- Incident response: verdict with confidence level, impact, containment and hunting for other copies of the attack.
- Python automation: `.eml` parsing with the standard library (`email`, `html.parser`), link text vs. destination comparison and programmatic IOC defanging.
- Framework mapping: MITRE ATT&CK T1566.002 (Spearphishing Link) and T1583.001 (lookalike domains); NIST CSF 2.0 DE.AE, RS.AN, RS.MI and PR.AT; ISO/IEC 27001:2022 controls 5.7, 5.24-5.28, 6.3 and 8.23.
- GRC/LGPD layer: decision tree for incident notification to ANPD and data subjects (ANPD Resolution No. 15/2024: three business days, supplementation within 20 business days), applied as a teaching mapping; not applicable in the simulation, as no real personal data is involved.
- Technical communication: a structured report another analyst can reproduce.

## What is in this repository

- `relatorio-investigacao-phishing.md`, full investigation report (Portuguese)
- `hashes.txt`, evidence integrity (SHA-256)
- `parse_eml.py`, evidence extractor for the `.eml` (standard library only)
- `iocs.csv`, indicators of compromise (defanged)
- `regras-deteccao/`, Sigma rule (`.yml`) over DNS/proxy logs to answer "who clicked?", with expected false positives documented
- `amostra/amostra-simulada.eml`, simulated sample analyzed
- `evidencias/`, sanitized screenshot of the author running the script (no username, machine or paths)

## How to reproduce

```bash
shasum -a 256 amostra/amostra-simulada.eml   # must match hashes.txt
python3 parse_eml.py amostra/amostra-simulada.eml
python3 parse_eml.py amostra/amostra-simulada.eml --json
python3 -m unittest test_parse_eml.py
```

Standard library only, no network access: the script reads the local `.eml` and prints headers, domains, authentication and links, all defanged, flagging link text that differs from its destination and domains using the "correios" brand outside the official domain.

## Limitations

Simulated sample with `.example` domains: reputation and DNS lookups return no real data, and the link page was not accessed, for safety. In a real case, the next steps would be WHOIS/domain age, reputation on VirusTotal/urlscan, and hunting the attack in email gateway logs.
