BeforeAll {
    Import-Module ActiveDirectory -ErrorAction Stop
    . $PSScriptRoot/../Private/Set-RiskRating.ps1
    function Get-SidObjectClass { param($Sid) [pscustomobject]@{ objectClass = 'user' } }
    function Find-ESC6 { }

    $script:FakeADCSObject = New-Object Microsoft.ActiveDirectory.Management.ADObject
}

Describe 'Set-RiskRating' {
    # Regression: ESC16 issues are CA issues with no IdentityReferenceSID. They were scored as template
    # issues, which threw "You cannot call a method on a null-valued expression."
    Context 'When the issue is a CA issue with no principal' {
        It 'Should score <Technique> without throwing' -ForEach @(
            @{ Technique = 'ESC16' }
            @{ Technique = 'ESC17' }
        ) {
            $issue = [pscustomobject]@{ Technique = $Technique; Name = 'CA01' }

            { Set-RiskRating -Issue $issue -ADCSObjects $script:FakeADCSObject -SafeUsers '-512$' -UnsafeUsers '-513$' } |
                Should -Not -Throw
        }

        It 'Should give ESC16 the CA base score of 3' {
            $issue = [pscustomobject]@{ Technique = 'ESC16'; Name = 'CA01' }

            Set-RiskRating -Issue $issue -ADCSObjects $script:FakeADCSObject -SafeUsers '-512$' -UnsafeUsers '-513$'

            $issue.RiskValue | Should -Be 3
        }
    }
}
