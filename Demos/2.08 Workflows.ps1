#
#        _| _ __|_           Script:  '2.08 Workflows.ps1'
#       (_|(_|_)| ) .        Author:  Paul 'Dash'
#      t r a i n i n g       Contact: paul@dash.training
#                            Created: 2021-09-29
#


# PowerShell Workflow is legacy Windows PowerShell 5.1 content; it is not supported in PowerShell 7.
# Run the PowerShell 7 comparison below as a selected block in a PowerShell 7 session.


# PARALLELISM
#################################################
workflow ParallelDemo {
    parallel {
        Get-Service
        Get-Process
    }
}

ParallelDemo # notice how objects will be returned in a mixed order


# PowerShell 7:
# ForEach-Object -Parallel can run the two commands concurrently in separate runspaces
# but does not provide workflow suspension or persistence.
if ($PSVersionTable.PSVersion.Major -ge 7) {
    'Service', 'Process' | ForEach-Object -Parallel {
        switch ($_) {
            'Service' { Get-Service }
            'Process' { Get-Process }
        }
    } -ThrottleLimit 2
}


# SUSPENDING
#################################################

workflow SuspendDemo {
    sequence {
        Get-Service -Name spooler
        Suspend-Workflow
        Get-Process -Name spoolsv
    }
}

SuspendDemo # workflow suspends in middle of execution
            # so the Get-Service output is returned
            # along with an object that represents a JOB...

# ...which you can list
# Note: Get-Job -Newest does not order by end time reliably, so pick the
# suspended workflow job explicitly by state instead.
$WorkflowJob = Get-Job -State Suspended | Select-Object -First 1

# you can also resume running from the point where it was suspended
Resume-Job -Job $WorkflowJob
Get-Job -Id $WorkflowJob.Id

# to get the result, you have to ask for it
Receive-Job -Id $WorkflowJob.Id -Wait



# NOT WITHOUT PROBLEMS
#################################################

workflow ScopeDemo {
    $Name = 'Paul'
    Write-Host "Hello $Name"
}
ScopeDemo
# PROBLEM:    availability of certain commands
#             like the Write-Host which can't be used in WWF


# SOLUTION:   wrap them up in an InlineScript
workflow ScopeDemo {
    $Name = 'Paul'
    InlineScript {
        Write-Host "Hello $Name"
    }
}
ScopeDemo
# PROBLEM:    InlineScript launches separate PowerShell process
#             which doesn't have access to the Name in WWF memory


# SOLUTION:   put the Name in the InlineScript or reference it using $Using:
workflow ScopeDemo {
    $Name = 'Paul'
    InlineScript {
        Write-Host "Hello $Using:Name"
    }
}
ScopeDemo
# But at this point you may just be better off running the whole thing as a remote PowerShell script



# CLEANUP
#################################################
# Remove the demo job after inspecting its results. If interrupted, run this cleanup manually.
Remove-Job -name SuspendDemo,ScopeDemo -Force
