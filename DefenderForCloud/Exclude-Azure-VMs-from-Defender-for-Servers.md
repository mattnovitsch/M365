# Exclude Azure VMs from Microsoft Defender for Servers Using a Resource Tag

Exclude specific Azure virtual machines (for example, Linux developer workstations) from **Microsoft Defender for Servers** while the plan stays enabled for the rest of the subscription.

> **Tested:** Defender for Servers **Plan 2** enabled at the subscription level, two Ubuntu Azure VMs (one tagged, one untagged). The tagged VM was excluded, and the untagged VM kept Plan 2.

---

## Table of contents

- [Why you might need this](#why-you-might-need-this)
- [How it works](#how-it-works)
- [The tag](#the-tag)
- [Prerequisites](#prerequisites)
- [Step 1 – Tag the VMs](#step-1--tag-the-vms)
- [Step 2 – Run the script](#step-2--run-the-script)
- [Expected output](#expected-output)
- [Step 3 – Validate](#step-3--validate)
- [Undo the exclusion](#undo-the-exclusion)
- [Alternative: built-in Azure Policy](#alternative-built-in-azure-policy)
- [Important notes](#important-notes)
- [References](#references)

---

## Why you might need this

- Defender for Servers is normally enabled **per subscription**, so every eligible VM, scale set and Azure Arc-enabled machine in that subscription is covered and billed.
- Some machines in the subscription may already be licensed some other way. For example, Linux workstations covered by Microsoft Defender for Endpoint Plan 2 or Microsoft 365 E5/E7.
- Linux devices that Defender can't clearly identify as workstations are treated as servers by default, so they can be billed as servers.

Turning Defender for Servers off for selected VMs lets you keep the plan on for real servers and avoid paying for machines that are already covered.

---

## How it works

| Component | What it does | Excludes the VM by itself? |
|---|---|---|
| **Azure resource tag** (`MDC-Exclude`) | Marks which VMs you want excluded | **No.** A tag is only metadata. |
| **Resource-level pricing override** (`pricingTier = Free`) | Turns Defender for Servers off for that one VM, overriding the subscription setting | **Yes** |

The script finds VMs by the tag and then writes the pricing override (`Microsoft.Security/pricings/virtualMachines`) on each one through the Azure Resource Manager REST API.

---

## The tag

| Name | Value |
|---|---|
| `MDC-Exclude` | `True` |

- `MDC-Exclude` is a **customer-defined** tag name. Microsoft doesn't require any particular name or value, so use whatever fits your tagging standard and update the script to match.
- Azure tag **names** are case-insensitive, but tag **values** are case-sensitive. The script compares values with PowerShell's `-eq`, which isn't case-sensitive, so `True`, `true` and `TRUE` all match.

---

## Prerequisites

- **PowerShell 7.x** (recommended)
- **Az.Accounts** module, which provides `Connect-AzAccount`, `Set-AzContext` and `Invoke-AzRestMethod`. No other Az modules are needed.
  ```powershell
  Install-Module Az.Accounts -Scope CurrentUser
  ```
- **Permissions:**
  - To tag VMs: **Tag Contributor**, **Virtual Machine Contributor** or **Contributor**
  - To write the pricing override: **Security Admin** or **Owner** on the subscription (any role with `Microsoft.Security/pricings/write`)

---

## Step 1 – Tag the VMs

### One VM (Azure portal)

1. Go to **Virtual machines** and select the VM.
2. Select **Tags**.
3. Enter Name `MDC-Exclude` and Value `True`.
4. Select **Apply**.

### Many VMs (Azure portal)

1. Go to **Virtual machines** and select the checkboxes for the VMs to exclude.
2. Select **Assign tags**.
3. Enter Name `MDC-Exclude` and Value `True`.
4. Select **Save**.

---

## Step 2 – Run the script

Replace `<your-subscription-id>` with your subscription ID. Save the code as `Exclude-DefenderForServers.ps1` and run it from a file rather than pasting it into the console, because multi-line pastes can corrupt `$_` and URLs.

```powershell
<#
.SYNOPSIS
    Excludes Azure VMs tagged MDC-Exclude = True from Microsoft Defender for Servers
    by setting a resource-level pricing override (pricingTier = Free).

.NOTES
    Requires: Az.Accounts (Invoke-AzRestMethod). No other Az modules needed.
    Provided as-is. Test in a non-production subscription first.
#>

# Sign in if you are not already connected
# Connect-AzAccount

$sub = "<your-subscription-id>"
Set-AzContext -Subscription $sub | Out-Null
$api = "api-version=2024-01-01"

# 1. List all VMs in the subscription
$all = Invoke-AzRestMethod -Method GET -Path "/subscriptions/$sub/providers/Microsoft.Compute/virtualMachines?api-version=2024-07-01"
if ($all.StatusCode -ne 200) { "VM list failed: HTTP $($all.StatusCode)"; $all.Content; return }
$vms = ($all.Content | ConvertFrom-Json).value
"Found $($vms.Count) VM(s)"

# 2. Apply the Free override to VMs tagged MDC-Exclude = True/true
$body = '{ "properties": { "pricingTier": "Free" } }'
foreach ($vm in ($vms | Where-Object { $_.tags.'MDC-Exclude' -eq 'true' })) {
    $r = Invoke-AzRestMethod -Method PUT -Path "$($vm.id)/providers/Microsoft.Security/pricings/virtualMachines?$api" -Payload $body
    "Exclude $($vm.name): HTTP $($r.StatusCode)"
    if ($r.StatusCode -ge 400) { $r.Content }
}

# 3. Check the pricing state on every VM
$vms | ForEach-Object {
    $r = Invoke-AzRestMethod -Method GET -Path "$($_.id)/providers/Microsoft.Security/pricings/virtualMachines?$api"
    $p = if ($r.Content) { $r.Content | ConvertFrom-Json } else { $null }
    [pscustomobject]@{
        VM        = $_.name
        Tag       = $_.tags.'MDC-Exclude'
        HTTP      = $r.StatusCode
        Tier      = $p.properties.pricingTier
        SubPlan   = $p.properties.subPlan
        Inherited = $p.properties.inherited
    }
} | Format-Table -AutoSize
```

---

## Expected output

```text
Found 2 VM(s)
Exclude ubuntu-vm-01: HTTP 200

VM            Tag   HTTP Tier     SubPlan Inherited
--            ---   ---- ----     ------- ---------
ubuntu-vm-01  True   200 Free             False
ubuntu-vm-02         200 Standard P2      True
```

| Result | Meaning |
|---|---|
| `Tier = Free`, `Inherited = False` | The VM has its own override, so Defender for Servers is **off** for it |
| `Tier = Standard`, `Inherited = True` | The VM follows the subscription plan and is **covered and billed** |

---

## Step 3 – Validate

Allow time for these checks. In testing, new VMs took several hours to appear in Defender for Cloud Inventory.

| Check | Where | Excluded VM | Untagged VM |
|---|---|---|---|
| Pricing state | Step 3 of the script | `Free` / `False` | `Standard` / `True` |
| Agent deployment | VM → **Extensions + applications** | No `MDE.Linux` / `MDE.Windows` deployed by Defender for Cloud | `MDE.*` extension = Succeeded |
| Coverage | Defender for Cloud → **Inventory** → **Defender for Cloud** column | Off | On |
| Billing | **Cost Management** → Cost analysis, grouped by resource (allow 24–48 hours) | No Defender for Servers charges | Defender for Servers charges |

> The **Resource quantity** shown on the Defender plans page can still count excluded VMs. Check exclusions with the per-VM pricing state and Cost Management, not that count.

---

## Undo the exclusion

Deleting the resource-level override puts the VM back under the subscription plan (`Inherited = True`):

```powershell
Invoke-AzRestMethod -Method DELETE -Path "<vm-resource-id>/providers/Microsoft.Security/pricings/virtualMachines?api-version=2024-01-01"
```

---

## Alternative: built-in Azure Policy

To have the tag drive the exclusion automatically (including for VMs created later), Microsoft provides a built-in policy in the **Security Center – Granular Pricing** category:

**Configure Azure Defender for Servers to be disabled for resources (resource level) with the selected tag**

1. Azure portal → **Policy** → **Definitions** → search for the policy name above.
2. Select **Assign** and set the scope to a subscription or resource group.
3. On the **Parameters** tab, clear **Only show parameters that need input or review**.
4. Set the inclusion tag name to `MDC-Exclude`, and add the tag value exactly as it appears on your VMs (`True`) to the inclusion tag values.
5. On the **Remediation** tab, select **Create a remediation task** so VMs that are already tagged are covered.
6. Select **Review + create**, then **Create**.

---

## Important notes

- **A tag on its own does nothing.** The exclusion only takes effect once the pricing override is written, either by this script, the Microsoft at-scale script or the built-in policy.
- **New VMs aren't excluded automatically by the script.** Run it on a schedule (for example with an Azure Automation runbook) or use the built-in policy.
- **Apply the exclusion before the agent is deployed.** If Defender for Cloud already installed the Defender for Endpoint extension, the override doesn't uninstall it. Remove the extension separately if you need to.
- **All Defender for Servers features are turned off** for the excluded VM, not just endpoint protection. Make sure those machines are protected some other way (for example, Defender for Endpoint Plan 2 or Microsoft 365 E5/E7 for workstations).
- **Other Defender plans are separate.** The override applies only to the Defender for Servers (`VirtualMachines`) plan. Plans such as **Defender CSPM** are billed on their own.
- **This only works for Azure resources** (Azure VMs, scale sets and Azure Arc-enabled machines). Non-Azure servers associated through **Direct onboarding** can't be excluded individually, because that setting applies to the whole tenant.
- **Large subscriptions:** the VM list call returns one page of results. If the response includes a `nextLink`, page through the results. Current Az.Accounts versions support `-Paginate` on `Invoke-AzRestMethod`.

---

## References

### Microsoft Defender for Cloud – Defender for Servers

- [Protect your servers with Defender for Servers (enable or disable at the resource level, REST API, script and tag-based Azure Policy)](https://learn.microsoft.com/en-us/azure/defender-for-cloud/tutorial-enable-servers-plan)
- [Select a Defender for Servers plan and deployment scope](https://learn.microsoft.com/en-us/azure/defender-for-cloud/plan-defender-for-servers-select-plan)
- [Common questions – Defender for Servers (billing and device classification)](https://learn.microsoft.com/en-us/azure/defender-for-cloud/faq-defender-for-servers)
- [Use Direct onboarding for on-premises servers](https://learn.microsoft.com/en-us/azure/defender-for-cloud/onboard-machines-with-defender-for-endpoint)
- [Microsoft Defender for Cloud GitHub – Defender for Servers on resource level (ResourceLevelPricingAtScale.ps1)](https://github.com/Azure/Microsoft-Defender-for-Cloud/tree/main/Powershell%20scripts/Defender%20for%20Servers%20on%20resource%20level)

### REST API

- [Pricings – Update (Defender for Cloud REST API)](https://learn.microsoft.com/en-us/rest/api/defenderforcloud-composite/pricings/update?view=rest-defenderforcloud-composite-stable)
- [Pricings – operations: Get, List, Update, Delete (API version 2024-01-01)](https://learn.microsoft.com/en-us/rest/api/defenderforcloud/pricings?view=rest-defenderforcloud-2024-01-01)

### Azure PowerShell

- [Invoke-AzRestMethod (Az.Accounts)](https://learn.microsoft.com/en-us/powershell/module/az.accounts/invoke-azrestmethod?view=azps-15.6.0)

### Azure resource tags

- [Use tags to organize your Azure resources and management hierarchy](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/tag-resources)
- [Tag resources, resource groups, and subscriptions with the Azure portal](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/tag-resources-portal)

### Background – Defender for Endpoint on Linux desktops

- [Prerequisites for Microsoft Defender for Endpoint on Linux](https://learn.microsoft.com/en-us/defender-endpoint/mde-linux-prerequisites)
- [Secure Linux desktops with Microsoft Defender (Microsoft Tech Community)](https://techcommunity.microsoft.com/blog/microsoftthreatprotectionblog/secure-linux-desktops-with-microsoft-defender/4560822)

---

*Provided as-is, without warranty. Validate in a non-production environment before you use it in production.*
