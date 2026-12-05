BeforeAll {
    Import-Module ActiveDirectory -ErrorAction Stop
    . $PSScriptRoot/../Private/Convert-IdentityReferenceToSid.ps1
    . $PSScriptRoot/../Private/Find-ESC7.ps1
    function Set-RiskRating { }
    function Update-ESC7Remediation { }

    function New-FakeCA {
        param($CAAdministrator, $CertificateManager)
        $ca = New-Object Microsoft.ActiveDirectory.Management.ADObject
        $properties = @{
            objectClass             = 'pKIEnrollmentService'
            Name                    = 'CA01'
            DistinguishedName       = 'CN=CA01,CN=Enrollment Services,DC=contoso,DC=com'
            CanonicalName           = 'contoso.com/Configuration/CA01'
            CAHostDistinguishedName = 'CN=HOST01,DC=contoso,DC=com'
            CAAdministrator         = $CAAdministrator
            CertificateManager      = $CertificateManager
        }
        foreach ($key in $properties.Keys) {
            Add-Member -InputObject $ca -MemberType NoteProperty -Name $key -Value $properties[$key] -Force
        }
        $ca
    }
}

Describe 'Find-ESC7' {
    # Regression: Set-AdditionalCAProperty stores 'CA Unavailable' or 'Failure' in CAAdministrator and
    # CertificateManager when it cannot read the CA's security settings. Those strings were treated as
    # account names and failed with "Some or all identity references could not be translated."
    Context 'When the CA security settings could not be read (<Value>)' -ForEach @(
        @{ Value = 'CA Unavailable' }
        @{ Value = 'Failure' }
    ) {
        It 'Should not raise an error or return an issue' {
            $ca = New-FakeCA -CAAdministrator $Value -CertificateManager $Value

            $result = Find-ESC7 -ADCSObjects $ca -SafeUsers '-512$' -UnsafeUsers '-513$' -SkipRisk -ErrorAction Stop

            $result | Should -BeNullOrEmpty
        }
    }

    Context 'When a CA has a resolvable non-safe administrator' {
        It 'Should return an ESC7 issue for the administrator' {
            $ca = New-FakeCA -CAAdministrator 'BUILTIN\Administrators' -CertificateManager @()

            $result = Find-ESC7 -ADCSObjects $ca -SafeUsers '-512$' -UnsafeUsers '-513$' -SkipRisk -ErrorAction Stop

            $result.Technique | Should -Be 'ESC7'
            $result.IdentityReferenceSID | Should -Be 'S-1-5-32-544'
        }
    }
}
