BeforeAll {
    $script:ScriptPath = Join-Path -Path $PSScriptRoot -ChildPath '../Invoke-Locksmith.ps1'
    $script:ScriptAst = [System.Management.Automation.Language.Parser]::ParseFile(
        (Resolve-Path -Path $script:ScriptPath).Path, [ref]$null, [ref]$null)
}

Describe 'Standalone Invoke-Locksmith.ps1' {
    # Regression: the script's final line called Invoke-Locksmith with only some of its parameters,
    # so -OutputPath and -Credential were accepted, validated, and then silently ignored.
    It 'Should pass every script parameter to the Invoke-Locksmith call on its last line' {
        $scriptParameterNames = $script:ScriptAst.ParamBlock.Parameters.Name.VariablePath.UserPath
        $lastStatement = $script:ScriptAst.EndBlock.Statements[-1]
        $lastCommand = $lastStatement.PipelineElements[0]

        $lastCommand.GetCommandName() | Should -Be 'Invoke-Locksmith'

        $passedNames = $lastCommand.CommandElements |
            Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] } |
            ForEach-Object ParameterName

        $passedNames | Should -HaveCount $scriptParameterNames.Count
        foreach ($name in $scriptParameterNames) {
            $passedNames | Should -Contain $name
        }
    }

    # Regression: a space instead of a colon made the switch's value bind to -OutputPath.
    It 'Should pass the LocalCAOnly switch with a colon so its value does not bind positionally' {
        $lastCommand = $script:ScriptAst.EndBlock.Statements[-1].PipelineElements[0]
        $switchParameter = $lastCommand.CommandElements |
            Where-Object { $_ -is [System.Management.Automation.Language.CommandParameterAst] -and $_.ParameterName -eq 'LocalCAOnly' }

        $switchParameter.Argument | Should -Not -BeNullOrEmpty
    }
}
