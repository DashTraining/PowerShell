# Hyper-V Recovery Lab — practicing `Repair-VMConfigurationFile` safely

> Companion to [HyperVTools.psm1](HyperVTools.psm1). This walkthrough builds a disposable
> Hyper-V lab where you can inject failures into VM configuration and practice recovery
> with `Repair-VMConfigurationFile` — including rollback when a repair goes wrong.
>
> **Golden rule:** never practice on a host that runs anything you care about. Use a
> dedicated lab machine (or a nested Hyper-V VM), and take a snapshot before every scenario.

---

## 1. Prerequisites

- Windows 10/11 **Pro or Enterprise**, or Windows Server 2019+
- Hyper-V role enabled (`Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All`), then reboot
- An **elevated** PowerShell session (the module's recovery functions create/modify VM registrations)
- The Hyper-V PowerShell module (`Get-VMHost` must work)
- At least 20 GB of free disk for the lab (small VHDXs are enough)

Verify:

```powershell
Get-VMHost          # must return host settings without error
Import-Module .\HyperVTools.psd1
Get-Command Get-VMConfigurationFile, Get-VHDParentChain, Repair-VMConfigurationFile
```

## 2. Build the lab

```powershell
# A private lab switch (no physical NIC needed for the exercises)
New-VMSwitch -Name 'RecoveryLab' -SwitchType Internal

# A small throwaway VM to be the patient
$labDir = 'C:\HyperVLab'
New-Item -ItemType Directory -Path $labDir -Force | Out-Null
New-VHD -Path "$labDir\LabVM.vhdx" -SizeBytes 4GB -Dynamic
New-VM -Name 'LabVM' -Path "$labDir\VMs" -VhdPath "$labDir\LabVM.vhdx" -SwitchName 'RecoveryLab' -Generation 2
Get-VM LabVM | Set-VM -MemoryStartupBytes 512MB   # keep it light
```

Take your safety net:

```powershell
Checkpoint-VM -Name 'LabVM' -SnapshotName 'PreLab'   # only if the VM has ever run; otherwise snapshot the lab folder
```

## 3. Baseline: the read-only tools

Before touching anything, practice the safe diagnostics (they never modify state):

```powershell
Get-VMConfigurationFile -VMName 'LabVM'        # inventory + does the .vmcx exist?
Get-VMConfigurationFile -OnlyMissing           # only VMs with missing configuration
Get-VHDParentChain -Path "$labDir\LabVM.vhdx"  # disk chain + leaf VHD info
```

## 4. Scenario A — missing configuration file (the classic break)

Simulate a lost `.vmcx` (as happens after disk cleanup, sync accidents, or partial restores):

1. Stop the VM: `Stop-VM -Name 'LabVM'`
2. Move the configuration away: find it with `Get-VMConfigurationFile -VMName 'LabVM'`, then rename the `.vmcx` (e.g. `LabVM.vmcx.bak`) in the `Virtual Machines\<GUID>` folder.
3. Observe the break:

   ```powershell
   Get-VMConfigurationFile -OnlyMissing     # LabVM should appear here
   Get-VM                                  # LabVM is now a "broken" registration
   ```

4. Repair it:

   ```powershell
   Repair-VMConfigurationFile -VMName 'LabVM' -VhdPath "$labDir\LabVM.vhdx" -SwitchName 'RecoveryLab'
   ```

   The function creates a temporary **scaffold VM**, patches its configuration with the
   original VM's identity (GUID + name), removes the scaffold, and re-registers the
   original VM. Watch the `Recovery-<GUID>` workspace it creates under the host's
   `VirtualMachinePath` — that is your audit trail.

5. Verify: `Get-VMConfigurationFile -VMName 'LabVM'` shows `ConfigurationFileExists = True`, and `Get-VM LabVM` works again.

## 5. Scenario B — failure injection

Practice the failure modes the repair can hit, so you recognize them in the field:

| Injection | How | What you should see |
|---|---|---|
| Missing `.vmcx` | Rename it (Scenario A, step 2) | `Get-VMConfigurationFile -OnlyMissing` lists the VM |
| Corrupted `.vmcx` | Overwrite a few bytes: `$b=[IO.File]::ReadAllBytes($p); $b[100]=0xFF; [IO.File]::WriteAllBytes($p,$b)` | `Import-VM` fails; `Get-VMConfigurationFile` still lists it |
| Stale VM record | `Remove-Item` the `.vmcx` **and** leave the `MSVM_ComputerSystem` CIM record (do not `Remove-VM`) | The record has no configuration; repair must clean it up (`Remove-CimInstance` path) |
| Missing parent VHD | Rename a parent in a checkpoint chain | `Get-VHDParentChain` throws `Virtual disk chain is missing ...` before any repair starts |

For each: run the diagnostic first, then `Repair-VMConfigurationFile` with `-WhatIf` to
preview (it prints the summary object and changes nothing), then without `-WhatIf`.

## 6. Rollback — when a repair goes wrong

The repair is not magic: everything it creates lives in two places you can clean up.

```powershell
# 1. Inspect what the repair created
Get-VMConfigurationFile -OnlyMissing
Get-ChildItem "$(Get-VMHost).VirtualMachinePath" -Directory -Filter 'Recovery-*'

# 2. Remove a partially repaired VM registration
Remove-VM -Name '<repaired name>' -Force -ErrorAction SilentlyContinue

# 3. Remove the recovery workspace (scaffold + patched copies)
Remove-Item "$(Get-VMHost).VirtualMachinePath\Recovery-<GUID>" -Recurse -Force

# 4. Restore the pre-lab state
#    - If you kept the original .vmcx backup: copy it back and Import-VM -Path ... -Register
#    - Otherwise: delete the VM's folder under VirtualMachinePath and recreate from scratch:
#      New-VHD ...; New-VM ...
#    - Nested-lab users: roll the lab VM back to its 'PreLab' snapshot
```

**Rule of thumb:** if a repair fails mid-way, do NOT retry blindly. Run the rollback
steps first, verify with `Get-VMConfigurationFile`, then retry.

## 7. Lab teardown

```powershell
Stop-VM -Name 'LabVM' -TurnOff -Force -ErrorAction SilentlyContinue
Remove-VM -Name 'LabVM' -Force -ErrorAction SilentlyContinue
Remove-VMSwitch -Name 'RecoveryLab' -Force -ErrorAction SilentlyContinue
Remove-Item $labDir -Recurse -Force -ErrorAction SilentlyContinue
Get-ChildItem "$(Get-VMHost).VirtualMachinePath" -Directory -Filter 'Recovery-*' |
    Remove-Item -Recurse -Force
```

## 8. Automated coverage (no Hyper-V host required)

[HyperVTools.Tests.ps1](HyperVTools.Tests.ps1) (Pester) covers the risky pieces without
a real host: byte-level identity patching (`replaceByteSequence`,
`updateVMBinaryIdentity`), artifact renaming (`renameVMRecoveryArtifacts`), chain
validation (`Get-VHDParentChain`), and the `Repair-VMConfigurationFile` guard paths
(no-match throw, `-WhatIf` preview). Run them anywhere:

```powershell
Invoke-Pester .\HyperVTools.Tests.ps1
```

Use the unit tests to validate changes to the patching logic; use this lab to validate
the end-to-end recovery behavior on a real host.