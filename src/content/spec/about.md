---
description: "Julien Houry is a DFIR consultant who has worked on about 60 incidents, including ransomware, BEC, data theft and one state-sponsored APT intrusion."
---

# About

I'm Julien Houry, a digital forensics and incident response (DFIR) consultant. I lead incident response engagements, from the first triage call to the executive debrief.

- **About 60 incidents**: ransomware, business email compromise (BEC), data theft and one state-sponsored APT intrusion, for clients in defense, government, European institutions and media.
- **About 20 engagements handled end to end** as an independent consultant.
- **Threat hunting operations alongside NATO forces.**
- **Cloud investigations in AWS, Azure and GCP**, with the GIAC Cloud Forensics Responder (GCFR) certification, earned in 2024.
- **Published research on how forensic artifacts work**, for example how Windows creates Prefetch files, traced with WinDbg kernel debugging.

## What I do

- **Engagement leadership.** I scope the investigation and coordinate the technical teams involved.
- **Forensics on Windows, macOS and Linux.** I investigate endpoints, networks and storage. One example: proving file deletion on macOS for a commercial dispute.
- **Executive reporting and remediation planning.** I plan the remediation and keep the client's leadership briefed until the incident is contained and remediated.
- **Threat hunting and proactive threat assessments.** I run them alongside incident response, and I also work on EDR/SIEM architecture and integration.
- **Building and growing IR services.** I have onboarded retainer clients and worked with sales teams on service proposals.

## Experience

I have handled intrusions for more than five years, across two roles.

- **NetDefender Consulting, independent DFIR consultant.** I ran my own practice: about 20 engagements covering BEC, data theft and forensic work for commercial disputes.
- **Airbus Protect, CSIRT (incident response team).** I worked on about 40 incidents (ransomware, BEC and the state-sponsored APT intrusion) and ran threat hunting operations alongside NATO forces.

## Research

Before I rely on a forensic artifact in a report, I want to understand how it is created. I publish that research here, and my scripts and tools are on [GitHub](https://github.com/y0sh1mitsu).

- [How are Prefetch files created?](/posts/how-are-prefetch-created/) (2025): I traced the Windows Prefetch creation path with WinDbg kernel debugging (SysMain, the PrefetchTracesReady kernel event, NtQuerySystemInformation) and cross-checked it against Windows Internals and the original Microsoft patent.
- [From Alert to Insight: The Art of Incident Classification](/posts/qualify-an-incident/) (2025): a practical guide to classifying and scoping an incident (context, affected assets, logging, identity, backups, exposure).
- [Respond to a TA2541 intrusion](/posts/ta2541/) (2023): I emulated the TA2541 infection chain (VBS, PowerShell, AsyncRAT injected into RegSvcs.exe) and investigated it with Velociraptor (hunts, YARA, Hollows Hunter), ending with an MFT/USN timeline.

## Contact

You can reach me on [LinkedIn](https://www.linkedin.com/in/julienhoury/).
