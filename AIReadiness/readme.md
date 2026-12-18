# Securing Generative AI Usage with Microsoft Security

Generative AI introduces a new challenge for security teams: **you cannot secure what you cannot see**.

AI usage can appear in several forms across the enterprise:

- Users accessing public generative AI services from browsers
- Developers installing local AI coding agents and CLI tools
- AI agents connecting to Model Context Protocol (MCP) servers and tools
- AI agents processing files, websites, repositories, prompts, and tool output
- AI applications interacting with sensitive corporate information

The goal should not be to block AI. The goal is to establish **visibility, understand risk, and put appropriate guardrails around how AI is used**.

## What's New (December 2026 Update)

| Area | Update |
| --- | --- |
| **Perception (assessment planning)** | Added Perception as a distinct AI security assessment discussion area. Confirm scope, technical feasibility, onboarding, timing, cost, and expected outputs before customer positioning. This guide does not claim a verified Perception product feature set. |
| **Local AI agent discovery (Defender for Endpoint)** | Discovery covers supported Windows agents and macOS agents in preview, subject to current Microsoft documentation. Agents appear after observed activity; discovery is not a full software inventory. |
| **Discovery licensing** | Review current Defender for Endpoint Plan 2 and additional risk insight licensing requirements before deployment. |
| **Advanced Hunting** | Investigate local agents through `AgentsInfo` and, where available, Exposure Graph data. |
| **AI agent runtime protection** | Review supported agent-native and network inspection methods, preview status, and limitations. |
| **Secure Score AI-Readiness** | Review device recommendations for TPM 2.0, VBS, HVCI, and Windows LAPS. |
| **Purview DSPM** | Use the newer Data Security Posture Management experience rather than assuming the classic DSPM for AI experience receives new capabilities. |
| **Shadow AI** | Confirm Frontier, licensing, endpoint, and Intune prerequisites against current documentation. |

## Government Cloud Availability

Microsoft 365 Government environments do not always have feature parity with Commercial. Validate each capability in GCC, GCC High, and DoD before committing to an architecture or customer deliverable.

| Capability | Commercial | GCC / GCC High / DoD |
| --- | --- | --- |
| Defender for Endpoint core | Available, subject to service requirements | Government offerings available; check feature differences |
| Local AI agent discovery | Supported platforms and preview states vary | Microsoft documentation identifies sovereign/national cloud restrictions |
| Shadow AI | Verify preview and licensing prerequisites | Do not assume support without documentation |
| AI agent runtime protection | Verify preview status and supported agents | Verify availability |
| Defender for Cloud Apps discovery | Available, subject to licensing | Validate government-specific workflows |
| Purview AI data security / DSPM | Depends on capability and license | Verify individual capabilities |
| Microsoft 365 Baseline Security Mode | Verify subscription and settings | Verify individual settings |
| **Perception** | **Availability and scope to be confirmed** | **Availability not established; confirm before positioning** |

References:
- [Microsoft Defender for Endpoint for US Government](https://learn.microsoft.com/en-us/defender-endpoint/gov)
- [Discover local AI agents](https://learn.microsoft.com/en-us/defender-endpoint/discover-local-ai-agents)
- [Understand Shadow AI](https://learn.microsoft.com/en-us/microsoft-365/admin/manage/agent-shadow-ai?view=o365-worldwide)
- [Baseline security mode settings](https://learn.microsoft.com/en-us/microsoft-365/baseline-security-mode/baseline-security-mode-settings?view=o365-worldwide)

## Questions Microsoft Security Can Help Answer

| Security question | Microsoft capability or discussion area |
| --- | --- |
| What local AI agents are active, and on which devices? | Microsoft Defender for Endpoint |
| What MCP servers and risky agent configurations are visible? | Microsoft Defender for Endpoint / Advanced Hunting |
| What sensitive assets can agents reach? | Exposure Management, where supported |
| Can supported agent activity be inspected for prompt injection? | Defender for Endpoint AI agent runtime protection |
| Are endpoints hardened against AI-era attacks? | Secure Score AI-Readiness recommendations |
| Which cloud AI services are users accessing? | Defender for Cloud Apps |
| Can AI services be sanctioned or unsanctioned? | Defender for Cloud Apps |
| What sensitive information is exposed to AI usage? | Microsoft Purview DSPM |
| Where can unmanaged AI agents be reviewed? | Shadow AI in Microsoft 365 admin center |
| What foundational M365 controls should be reviewed? | Microsoft 365 Baseline Security Mode |
| **How should an AI security assessment be scoped, deployed, priced, and evaluated?** | **Perception assessment discovery and validation** |

## AI Security Layers at a Glance

| Layer | Security question | Microsoft capability |
| --- | --- | --- |
| Endpoint readiness | Are devices hardened for AI-era threats? | Secure Score AI-Readiness |
| Local AI discovery | What agents are active, and what can they reach? | Defender for Endpoint |
| Shadow AI | What unmanaged agents are being used? | Microsoft 365 admin center Shadow AI |
| Cloud AI discovery | What AI sites, apps, and domains are accessed? | Defender for Cloud Apps |
| Data guardrails | What sensitive information can users share with AI? | Microsoft Purview |
| Runtime guardrails | Is a supported agent encountering prompt injection? | Defender for Endpoint runtime protection |
| Microsoft 365 hardening | Which foundational security settings need review? | Baseline Security Mode |
| **AI security assessment** | **How can an organization evaluate AI security risk and plan next steps?** | **Perception (validate assessment scope and outputs)** |

## Where Do I Start?

Start with visibility, then assess risk, governance, and enforcement. Do not block AI tools without first understanding the use case and potential impact.

### 1. Discover Local AI Agents

**Where:** [Microsoft Defender portal](https://security.microsoft.com)

**Navigation:** **Assets > AI agents > Local agents**, where supported.

**Prerequisites:** Appropriate Defender for Endpoint licensing, onboarded devices, active Microsoft Defender Antivirus and supported platforms/versions. Check current requirements before customer deployment.

**Note:** An installed but unused agent may not be listed because discovery relies on observed activity. Government cloud availability is restricted.

**Advanced Hunting starter query: local agent inventory**

```kusto
AgentsInfo
| where Platform == "LocalAgents"
| summarize arg_max(Timestamp, *) by AgentId
| where LifecycleStatus !in~ ("Deleted", "Uninstalled")
| extend AgentMetadata = RawAgentInfo.localAgentMetadata
| extend Device = tostring(AgentMetadata.deviceName),
         Account = tostring(AgentMetadata.accountName),
         Vendor = tostring(AgentMetadata.vendor)
| project Timestamp, Name, Version, Device, Account, Vendor, LifecycleStatus
| order by Timestamp desc
```

**Advanced Hunting starter query: risky configurations**

```kusto
AgentsInfo
| where Platform == "LocalAgents"
| summarize arg_max(Timestamp, *) by AgentId
| where LifecycleStatus !in~ ("Deleted", "Uninstalled")
| extend Metadata = RawAgentInfo.localAgentMetadata
| extend AutoApprove = tostring(Metadata.autoApprove),
         TrustedProcess = tostring(Metadata.trustedProcess)
| where AutoApprove =~ "true" or TrustedProcess =~ "false"
| project Timestamp, Name, Version, AutoApprove, TrustedProcess
```

`autoApprove` and `trustedProcess` are strings; compare to `"true"` and `"false"`.

References:
- [Local AI agent discovery overview](https://learn.microsoft.com/en-us/defender-endpoint/local-agent-discovery-overview)
- [Discover local AI agents](https://learn.microsoft.com/en-us/defender-endpoint/discover-local-ai-agents)

### 2. Understand Shadow AI

Use Shadow AI capabilities in the Microsoft 365 admin center, where available, to understand unmanaged or unapproved agent usage. Confirm Frontier enrollment, Microsoft 365 licensing, Defender for Endpoint integration, and device management prerequisites.

### 3. Discover Cloud AI Services

Use Defender for Cloud Apps discovery to identify generative AI websites and cloud services in use. Investigate usage, users, risk, and sanctioning decisions before applying enforcement.

**Where:** [Microsoft Defender portal](https://security.microsoft.com)

### 4. Assess Data Risk with Microsoft Purview

Use Data Security Posture Management to understand sensitive data exposure and AI-related data security risks. Review relevant data classification, DLP, and governance controls before enabling policies.

**Where:** [Microsoft Purview portal](https://purview.microsoft.com)

### 5. Review Runtime Protection

Evaluate Defender for Endpoint AI agent runtime protection for supported agents and configurations. Verify inspection methods, preview limitations, supported platforms, licensing, and audit/block behavior before deployment.

### 6. Review Microsoft 365 Baseline Security Mode

Use Baseline Security Mode to review Microsoft 365 security defaults and potential application impacts. Test changes before broad enforcement.

### 7. Assess AI Security Readiness with Perception

**Purpose:** Include Perception as a dedicated **AI security assessment discussion area** alongside discovery, data protection, runtime protection, and hardening. Its exact product capabilities and customer availability must be validated before presenting specific technical outcomes.

#### Customer discovery questions

1. **Scope:** Which AI applications, agents, models, and environments need to be evaluated?
2. **Objectives:** Which AI security risks or readiness gaps are the customer trying to understand?
3. **Technical feasibility:** Which environments and workloads are supported, and what access or integrations are required?
4. **Onboarding:** What prerequisites, permissions, setup steps, and expected deployment time apply?
5. **Cost:** What licensing, consumption, assessment, or service costs are involved?
6. **Outputs:** What evidence, findings, reports, or recommendations will the assessment actually provide?
7. **Next steps:** Who owns the pilot, what success criteria apply, and how will findings translate into remediation?

#### Suggested customer conversation

> We would like to evaluate whether Perception can help address your AI security assessment objectives. First, let's confirm the AI workloads in scope, the technical prerequisites, the expected time and cost, and the findings you would need from a pilot. We can then determine whether it is a good fit and agree on measurable next steps.

#### Readiness checklist

- [ ] Confirm the Perception offering and its supported scenarios with the product team.
- [ ] Validate tenant, cloud, and geographic availability, including government environments.
- [ ] Confirm access, permissions, onboarding dependencies, and data-handling requirements.
- [ ] Establish an estimated onboarding timeline and identify technical owners.
- [ ] Confirm pricing/licensing and any pilot costs.
- [ ] Review a supported demonstration or sample assessment output.
- [ ] Define customer success criteria and next-step ownership.

> **Important:** Perception is listed here as an assessment topic, **not as a verified, generally available Defender or Purview control**. Do not promise automated scanning, specific detections, remediation, licensing, or cloud support without product documentation or confirmation from the Perception team.

## Recommended Customer Engagement Sequence

1. **Discover:** Inventory AI services and agents using supported Microsoft security experiences.
2. **Understand exposure:** Correlate users, devices, data, assets, and agent configurations.
3. **Assess:** Discuss Perception where appropriate, validate its scope, and establish assessment success criteria.
4. **Protect:** Apply proportionate endpoint, data, runtime, and Microsoft 365 controls.
5. **Validate:** Measure improvements, review findings, and refine governance over time.

## Documentation and Verification

Microsoft security features, licensing, preview states, and cloud availability change. Always validate the current Microsoft Learn documentation and customer tenant capabilities before presenting this guide as an implementation commitment.

This guide is an AI-readiness discussion and planning resource, not a guarantee that every listed capability is available in every tenant.
