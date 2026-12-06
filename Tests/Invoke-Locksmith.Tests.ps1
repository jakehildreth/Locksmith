BeforeAll {
    . $PSScriptRoot/../Public/Invoke-Locksmith.ps1
    function Test-IsRSATInstalled { throw 'REACHED-BODY' }
}

Describe 'Invoke-Locksmith -OutputPath' {
    BeforeAll {
        $script:TestFolder = Join-Path -Path $TestDrive -ChildPath 'folder'
        $script:TestFile = Join-Path -Path $TestDrive -ChildPath 'file.csv'
        New-Item -Path $script:TestFolder -ItemType Directory | Out-Null
        New-Item -Path $script:TestFile -ItemType File | Out-Null
        Mock Write-Host { }
    }

    # Regression: the default error printed the ValidateScript body and never said what was wrong.
    Context 'When OutputPath is an existing file' {
        It 'Should explain that OutputPath must be a directory and include the value' {
            { Invoke-Locksmith -OutputPath $script:TestFile } |
                Should -Throw -ExpectedMessage "*OutputPath must be a directory, not a file. Got: $($script:TestFile)*"
        }
    }

    Context 'When OutputPath is an existing directory' {
        It 'Should not reject it at parameter binding' {
            { Invoke-Locksmith -OutputPath $script:TestFolder } |
                Should -Throw -ExpectedMessage '*REACHED-BODY*'
        }
    }

    Context 'When OutputPath does not exist' {
        It 'Should create the directory before scanning in Mode <Mode>' -ForEach @(
            @{ Mode = 2 }
            @{ Mode = 3 }
        ) {
            $newPath = Join-Path -Path $TestDrive -ChildPath "new-$Mode\nested"

            { Invoke-Locksmith -Mode $Mode -OutputPath $newPath } |
                Should -Throw -ExpectedMessage '*REACHED-BODY*'

            $newPath | Should -Exist
        }

        It 'Should not create the directory in Mode 0, which writes no files' {
            $newPath = Join-Path -Path $TestDrive -ChildPath 'new-0'

            { Invoke-Locksmith -Mode 0 -OutputPath $newPath } |
                Should -Throw -ExpectedMessage '*REACHED-BODY*'

            $newPath | Should -Not -Exist
        }
    }
}
